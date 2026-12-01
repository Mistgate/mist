"""Concurrent Windows downloads through shared Hysteria A/B to one Linux WSL2 exit."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
from itertools import product
import json
import math
from pathlib import Path
import platform
from queue import Empty, Queue
import secrets
import socket
import subprocess
import tempfile
import threading
import time

from lab.certs import make_cert
from lab.download import sha256_file
from lab.fetch_hysteria import windows_asset
from lab.multi_vm_checks import validate
from lab.resource_sample import snapshot
from lab.session_client import DEFAULT_STREAM_PROBE_INTERVAL, SessionClient
from run_vm import ROOT, split_paths, write_line


SCENARIOS = ("healthy", "pause_a", "cut_a")


@contextmanager
def guest_controller(args, directory, password, fields, *, module="lab.vm_multi_exit"):
    command = ["wsl.exe", "-d", args.distro, "--cd", args.guest_dir, "--exec", "/usr/bin/env",
               "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "python3", "-B", "-u", "-m", module, "--binary", args.guest_binary]
    lifecycle = {}
    with tempfile.TemporaryFile(mode="w+b") as errors, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True,
        encoding="utf-8", cwd=ROOT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
    ) as process:
        messages = Queue()

        def read_output():
            try:
                for line in process.stdout:
                    messages.put(line)
            finally:
                messages.put(None)

        reader = threading.Thread(target=read_output, name="vm-multi-control")
        reader.start()

        def receive(expected, timeout=15):
            try:
                line = messages.get(timeout=timeout)
            except Empty:
                raise TimeoutError(f"Linux peer did not send {expected}") from None
            if line is None:
                errors.seek(0)
                raise RuntimeError("Linux peer exited: " + errors.read()[-4000:].decode("utf-8", "replace"))
            result = json.loads(line)
            if result.get("event") != expected:
                raise RuntimeError(f"unexpected Linux response {result.get('event')!r}")
            return result

        def control(command):
            write_line(process.stdin, command)
            return receive({"release": "released", "stop": "stopped"}.get(command, command))

        initialized = False
        try:
            write_line(process.stdin, {
                "bind_host": args.guest_ip, "certificate": (directory / "server.crt").read_text(),
                "private_key": (directory / "server.key").read_text(), "password": password,
                **fields,
            })
            ready = receive("ready", 30)
            initialized = True
            yield ready, control, lifecycle
        finally:
            try:
                if initialized and process.poll() is None:
                    lifecycle["stopped"] = control("stop")
            except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
                lifecycle["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    lifecycle["error"] = "Linux controller did not stop after control EOF"
                reader.join(5)
                if reader.is_alive():
                    raise RuntimeError("Linux control reader did not stop")
                lifecycle["returncode"] = process.returncode
                errors.seek(0, 2)
                lifecycle["stderr_bytes"] = errors.tell()


def guest(args, directory, password, seed):
    return guest_controller(args, directory, password, {
        "sessions": args.clients, "seed": seed, "file_bytes": args.file_mib * 1024 * 1024,
        "prefix_bytes": 16384, "ttl": 15, "duration_seconds": args.seconds,
    })


class Download:
    def __init__(self, port, flow, destination, deadline):
        self.port, self.flow, self.destination, self.deadline = port, flow, destination, deadline
        self.lock = threading.Lock()
        self.prefix = threading.Event()
        self.done = threading.Event()
        self.channel = None
        self.received = 0
        self.event_time = None
        self.event_bytes = None
        self.first_ms = self.completed_ms = None
        self.error = None
        self.eof = False
        self.app_connections = self.requests = 0
        self.worker = threading.Thread(target=self._run, name="mist-vm-download")

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *exc):
        if not self.done.is_set() and self.channel is not None:
            try:
                self.channel.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.worker.join(self.deadline + 1)
        if self.worker.is_alive():
            raise RuntimeError("download worker did not stop")

    def mark_event(self, when):
        with self.lock:
            self.event_time, self.event_bytes = when, self.received

    def _run(self):
        try:
            with socket.create_connection(("127.0.0.1", self.port), self.deadline) as channel:
                self.channel = channel
                self.app_connections += 1
                channel.sendall(bytes.fromhex(self.flow["request_hex"]))
                self.requests += 1
                channel.shutdown(socket.SHUT_WR)
                with self.destination.open("wb") as output:
                    while chunk := channel.recv(65536):
                        now = time.monotonic()
                        output.write(chunk)
                        with self.lock:
                            self.received += len(chunk)
                            if self.event_time is not None and self.first_ms is None:
                                self.first_ms = (now - self.event_time) * 1000
                        if self.received >= self.flow["prefix_bytes"]:
                            self.prefix.set()
                self.eof = True
                if self.event_time is not None:
                    self.completed_ms = (time.monotonic() - self.event_time) * 1000
        except OSError as exc:
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            self.done.set()

    def result(self):
        return {
            "index": self.flow["index"], "bytes_received": self.received,
            "sha256": sha256_file(self.destination) if self.destination.exists() else None,
            "eof": self.eof, "error": self.error, "app_connections": self.app_connections,
            "requests": self.requests, "bytes_at_event": self.event_bytes,
            "first_byte_after_event_ms": self.first_ms, "completion_after_event_ms": self.completed_ms,
        }


def wait_until(predicate, seconds, description):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.01)
    raise TimeoutError(description)


def trial(args, directory, scenario, seed, *, policy="tuned", probe_interval=DEFAULT_STREAM_PROBE_INTERVAL,
          guest_fixture=guest, path_fixture=split_paths):
    result = {"scenario": scenario, "seed": seed, "intended_clients": args.clients,
              "detection_policy": policy, "stream_probe_interval_seconds": probe_interval}
    password = secrets.token_urlsafe(32)
    with guest_fixture(args, directory, password, seed) as (peer, control, lifecycle):
        result["peer"] = {**peer, "flows": [{k: v for k, v in flow.items() if k != "token"}
                                            for flow in peer["flows"]]}
        with ExitStack() as stack:
            paths, address_a, address_b, retries = path_fixture(stack, args.binary, directory, peer, password)
            (a, route_a), (b, route_b) = paths
            result.update(ingress_a={"os": "Windows", "udp": address_a},
                          ingress_b={"os": "Linux", "udp": address_b},
                          shared_forward_ports={"a": a, "b": b}, startup_retries=retries)
            clients, apps = [], []
            for flow in peer["flows"]:
                client = stack.enter_context(SessionClient((a, b), directory, bytes.fromhex(flow["token"]),
                                                           stream_probe_interval=probe_interval))
                clients.append(client)
                app = stack.enter_context(Download(client.port, flow,
                                                   directory / f"download-{flow['index']}.bin", args.deadline))
                apps.append(app)
            wait_until(lambda: all(app.prefix.is_set() for app in apps), args.deadline,
                       "not all downloads reached the common prefix barrier")
            wait_until(lambda: all(client.snapshot()["standby_control"]["ready"] for client in clients),
                       args.deadline, "not all B standby channels were authenticated")
            result.update(clients_before=[c.snapshot() for c in clients], before=control("snapshot"),
                          a_before=route_a.snapshot(), b_before=route_b.snapshot(),
                          resources_host_active=snapshot(include_child_resources=True))
            event_time = time.monotonic()
            for app in apps:
                app.mark_event(event_time)
            event = {"monotonic_seconds": event_time, "scenario": scenario}
            if scenario == "cut_a":
                event["route_change"] = route_a()
            elif scenario == "pause_a":
                event["pause"] = route_a.pause(args.pause_ms / 1000)
            result["trigger"] = event
            control("release")
            wait_until(lambda: all(app.done.is_set() for app in apps), args.deadline + args.seconds,
                       "not all downloads completed after the shared ingress event")
            for client in clients:
                client._worker.join(3)
                if client._worker.is_alive():
                    raise RuntimeError("session worker did not stop after download EOF")

            def retired():
                current = control("snapshot")
                pool = current["pool"]
                return current if all(pool[key] == 0 for key in
                                      ("issued_sessions", "active_sessions", "channels", "pending_bytes")) else None

            result.update(after=wait_until(retired, 5, "Linux shared exit retained closed sessions"),
                          apps=[app.result() for app in apps], clients_after=[c.snapshot() for c in clients],
                          a_after=route_a.snapshot(), b_after=route_b.snapshot())
            result["route_counter_deltas"] = {}
            for path in ("a", "b"):
                previous, following = result[path + "_before"], result[path + "_after"]
                # Earlier Hysteria relay fixtures expose datagram counts only.
                counters = ["to_exit", "from_exit"]
                if all("bytes_to_exit" in leg and "bytes_from_exit" in leg
                       for leg in previous["legs"] + following["legs"]):
                    counters += ["bytes_to_exit", "bytes_from_exit"]
                result["route_counter_deltas"][path] = {
                    name: sum(leg[name] for leg in following["legs"]) - sum(leg[name] for leg in previous["legs"])
                    for name in counters
                }
            result["stream_timer_poll_deltas"] = [
                after["stream_timer_polls"] - before["stream_timer_polls"]
                for before, after in zip(result["clients_before"], result["clients_after"])
            ]
    result["guest_stopped"] = lifecycle.get("stopped", {})
    result["guest_control"] = {k: v for k, v in lifecycle.items() if k != "stopped"}
    return result


def settled_resources(baseline):
    current = snapshot(include_child_resources=True)
    initial = current["tcp_states"].copy()
    start = time.monotonic()
    waited = False
    while (current["tcp_live"] != baseline["tcp_live"] and time.monotonic() - start < 2
           and current["python_thread_names"] == baseline["python_thread_names"]
           and not current["child_processes"] and current["udp_total"] == baseline["udp_total"]):
        time.sleep(0.02)
        current = snapshot(include_child_resources=True)
        waited = True
    current.update(tcp_settle_seconds=time.monotonic() - start if waited else 0,
                   initial_tcp_states=initial if waited else None)
    return current


def run(args):
    if args.output.exists():
        raise FileExistsError("choose a new output path")
    args.binary = args.binary.resolve() if args.binary else windows_asset()[0]
    args.guest_dir = subprocess.check_output(
        ["wsl.exe", "-d", args.distro, "--exec", "/bin/wslpath", "-a", str(ROOT)],
        encoding="utf-8", timeout=30).strip()
    if not args.guest_dir.startswith("/"):
        raise RuntimeError("could not resolve workspace in Linux")
    sources = ["run_multi_vm.py", "run_vm.py", "lab/vm_multi_exit.py", "lab/multi_vm_checks.py",
               "lab/shared_exit.py", "lab/session_exit.py", "lab/session_client.py", "lab/session_wire.py",
               "lab/hy2.py", "lab/resource_sample.py"]
    source_hashes = {name: sha256_file(ROOT / name) for name in sources}
    started = time.monotonic()
    errors = []
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", buffering=1) as output:
        def record(event, **fields):
            output.write(json.dumps({"event": event, "elapsed_seconds": round(time.monotonic() - started, 6),
                                     **fields}, separators=(",", ":")) + "\n")

        record("settings", started_utc=datetime.now(timezone.utc).isoformat(), os=platform.platform(),
               python=platform.python_version(), distro=args.distro, clients=args.clients, runs=args.runs,
               file_mib=args.file_mib, source_duration_seconds=args.seconds, pause_ms=args.pause_ms,
               seed=args.seed, scenarios=args.scenario or SCENARIOS,
               compare_detection=args.compare_detection, tuned_probe_interval_seconds=args.probe_interval,
               baseline_probe_interval_seconds=1.0 if args.compare_detection else None,
               policy_order="baseline,tuned on odd run numbers; tuned,baseline on even run numbers"
                            if args.compare_detection else "tuned only",
               route_counter_window="pre-event snapshots after all prefix/standby barriers through completed downloads and session retirement",
               route_counter_units="to_exit/from_exit count UDP datagrams; bytes_to_exit/bytes_from_exit count UDP payload bytes",
               hysteria_sha256=sha256_file(args.binary), source_sha256=source_hashes,
               topology="Windows apps, Mist clients, Hysteria A server and two shared Hysteria clients; Linux WSL2 Hysteria B server, one SharedExit and independent origins")
        snapshot()
        for repetition in range(args.runs):
            policies = [("tuned", args.probe_interval)]
            if args.compare_detection:
                policies.insert(0, ("baseline", 1.0))
                if repetition % 2:
                    policies.reverse()
            order = [name for name, _ in policies]
            seed = args.seed + repetition
            for scenario, (policy, interval) in product(args.scenario or SCENARIOS, policies):
                record("trial_start", run=repetition + 1, scenario=scenario, seed=seed,
                       detection_policy=policy, stream_probe_interval_seconds=interval, policy_order=order)
                baseline = snapshot(include_child_resources=True)
                with tempfile.TemporaryDirectory(prefix="mist-multi-vm-") as temporary:
                    directory = Path(temporary)
                    make_cert(directory)
                    try:
                        result = trial(args, directory, scenario, seed, policy=policy, probe_interval=interval)
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                        result = {"scenario": scenario, "seed": seed, "detection_policy": policy,
                                  "stream_probe_interval_seconds": interval,
                                  "validation_errors": [f"{type(exc).__name__}: {exc}"]}
                result["policy_order"] = order
                result["resources_host_before"] = baseline
                result["resources_host_after"] = settled_resources(baseline)
                if "validation_errors" not in result:
                    result["validation_errors"] = validate(result)
                record("trial", run=repetition + 1, **result)
                print(f"Run {repetition + 1}/{args.runs}, {scenario}, {policy}: {result['validation_errors'] or 'ok'}", flush=True)
                if result["validation_errors"]:
                    errors.append({"run": repetition + 1, "scenario": scenario, "seed": seed,
                                   "detection_policy": policy, "errors": result["validation_errors"]})
                    break
            if errors:
                break
        record("done", errors=errors)
    return not errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", required=True)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--guest-binary", default="/usr/local/bin/hysteria")
    parser.add_argument("--guest-ip")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--file-mib", type=int, default=1)
    parser.add_argument("--seconds", type=float, default=2)
    parser.add_argument("--pause-ms", type=float, default=280)
    parser.add_argument("--deadline", type=float, default=12)
    parser.add_argument("--seed", type=int, default=20261115)
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument("--compare-detection", action="store_true",
                        help="pair the original 1s stream timer with the configured interval, alternating order")
    parser.add_argument("--probe-interval", type=float, default=DEFAULT_STREAM_PROBE_INTERVAL,
                        help="stream timer interval in seconds for the tuned policy")
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    if (options.runs < 1 or not 2 <= options.clients <= 32 or not 1 <= options.file_mib <= 16
            or not math.isfinite(options.seconds) or not 0 < options.seconds <= 60
            or not math.isfinite(options.probe_interval) or not 0 < options.probe_interval <= 1
            or not all(math.isfinite(t) and 0 < t <= 120 for t in
                       (options.deadline, options.pause_ms / 1000))):
        parser.error("use positive runs, 2–32 clients, 1–16 MiB, source duration <=60s, time budgets <=120s and 0 < probe interval <=1s")
    raise SystemExit(0 if run(options) else 1)
