"""Run the mist field pilot on one already-selected home or mobile Windows connection."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
from queue import Empty, Full, Queue
import re
import secrets
import shlex
import socket
import subprocess
import tempfile
import threading
import time

from lab.certs import make_cert
from lab.download import REQUEST, download, sha256_file
from lab.fetch_hysteria import windows_asset
from lab.hy2 import HOST, client_paths
from lab.probe import Probe
from lab.session_client import DEFAULT_CONFIRM_FLOOR, SessionClient
from run_lab import INTERVAL, POST_FRAMES, PRE_FRAMES, ROOT, check_failover, observe


SCENARIOS = ("healthy", "duplex_hold_420ms", "hard_cut", "file_cut")
FILE_SIZE = 4 * 1024 * 1024
PATH_TIMEOUT = 0.6
APP_TIMEOUT = 15
MAX_CONTROL_LINE = 256 * 1024


class FieldError(RuntimeError):
    """A diagnostic safe to store in the report, without raw SSH/Hysteria output."""


def _ssh_command(args):
    if not re.fullmatch(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*", args.ssh):
        raise ValueError("use a named SSH alias or user@host without whitespace or SSH options")
    for value in (args.remote_dir, args.remote_binary):
        if not value.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("use absolute remote paths without control characters")
    command = (f"cd {shlex.quote(args.remote_dir)} && exec python3 -B -u -m lab.field_peer --binary "
               f"{shlex.quote(args.remote_binary)}")
    return ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            args.ssh, command]


@contextmanager
def _process_peer(command, request):
    """Bound both control message size and read time. Close stdin to release the remote fixture."""
    def dispatch(value):
        proc.stdin.write(json.dumps(value, separators=(",", ":")).encode("utf-8") + b"\n")
        proc.stdin.flush()

    def receive(event, timeout):
        try:
            line = incoming.get(timeout=timeout)
        except Empty:
            raise FieldError(f"timed out waiting for field peer {event}") from None
        if not line:
            raise FieldError(f"field control closed before {event}; verify SSH login, peer install and UDP listeners")
        try:
            message = json.loads(line)
        except (UnicodeError, ValueError):
            raise FieldError("field peer sent invalid JSON") from None
        if isinstance(message, dict) and message.get("event") == "error":
            # This peer generates fixed, sanitized diagnostics; do not pass untrusted stdout through.
            details = message.get("error")
            match = re.match(r"Hysteria ([AB]) could not start on ", details) if isinstance(details, str) else None
            if match:
                raise FieldError(f"remote Hysteria {match[1]} could not bind; check UDP port and permissions")
            raise FieldError(f"field peer reported a setup or protocol error before {event}")
        if not isinstance(message, dict) or message.get("event") != event:
            raise FieldError(f"unexpected field peer message while waiting for {event}")
        return message

    def read_output():
        try:
            while True:
                line = proc.stdout.readline(MAX_CONTROL_LINE + 1)
                if len(line) > MAX_CONTROL_LINE or not line.endswith(b"\n"):
                    line = None
                incoming.put_nowait(line)
                if line is None:
                    return
        except (Full, OSError, ValueError):
            return

    def snapshot():
        dispatch("snapshot")
        return receive("snapshot", 5)

    incoming = Queue(maxsize=4)
    with subprocess.Popen(command, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        reader = threading.Thread(target=read_output, name="field-ssh-stdout", daemon=True)
        reader.start()
        try:
            dispatch(request)
            ready = receive("ready", 40)
            yield ready, snapshot
        finally:
            try:
                if proc.poll() is None:
                    dispatch("stop")
            except (OSError, ValueError):
                pass
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            reader.join(timeout=2)


def _request(args, directory, password, token, file_bytes):
    request = {"bind_host": "0.0.0.0", "port_a": args.port_a, "port_b": args.port_b,
               "password": password, "token": token.hex(),
               "certificate": (directory / "server.crt").read_text(encoding="ascii"),
               "private_key": (directory / "server.key").read_text(encoding="ascii")}
    if file_bytes is not None:
        request["file_bytes"] = file_bytes
    return request


def _ssh_peer(args, directory, password, token, *, file_bytes=None):
    return _process_peer(_ssh_command(args), _request(args, directory, password, token, file_bytes))


def _selected_source(address, salt):
    # Mirrors the UDP connect/getsockname in lab.hy2._relay. Sends no packet.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(address)
        return hashlib.sha256(salt + socket.inet_aton(sock.getsockname()[0])).hexdigest()[:20]


def _origins(response):
    records = response.get("origin_connections")
    state = response.get("exit")
    if not isinstance(records, list) or not isinstance(state, dict):
        raise FieldError("field peer omitted session or origin evidence")
    return records, state


def _safe_ready(ready, file_trial, expected_ports):
    port = ready.get("target_port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise FieldError("field peer reported an invalid loopback target port")
    peer = {"target_port": port}
    if (ready.get("port_a"), ready.get("port_b")) != expected_ports or ready.get("target_host") != HOST:
        raise FieldError("field peer listening ports or loopback target differed from requested topology")
    peer.update(port_a=expected_ports[0], port_b=expected_ports[1], target_host=HOST)
    metadata = ready.get("environment", {})
    if not isinstance(metadata, dict):
        raise FieldError("invalid field peer environment")
    peer["environment"] = {name: metadata[name] for name in ("os", "kernel", "python", "transport_version")
                           if isinstance(metadata.get(name), str) and len(metadata[name]) <= 160}
    digest = metadata.get("transport_sha256")
    if isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest):
        peer["environment"]["transport_sha256"] = digest
    if file_trial:
        file = ready.get("file", {})
        digest = file.get("sha256") if isinstance(file, dict) else None
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or file.get("size") != FILE_SIZE:
            raise FieldError("field peer advertised an unexpected file size or digest")
        peer["file"] = {"size": FILE_SIZE, "sha256": digest}
    return peer


def _file_result(row, ready, snap):
    app, client = row["download"], row["client"]
    records, state = _origins(snap)
    errors = row["validation_errors"]
    if (len(records) != 1 or records[0]["requests"] != 1 or not records[0]["complete"]
            or records[0]["body_bytes_sent"] != FILE_SIZE):
        errors.append("origin did not serve one complete GET on one accepted socket")
    if (app["error"] or app["app_connections"] != 1 or app["requests"] != 1 or not app["eof"]
            or app["bytes_received"] != FILE_SIZE or app["sha256"] != ready["file"]["sha256"]):
        errors.append("download socket, EOF, size or SHA-256 differed from the fixture")
    change = app.get("route_change")
    if not change or app["bytes_at_event"] != FILE_SIZE // 4 or app["first_byte_after_event_ms"] is None:
        errors.append("the download failed to cross the 1 MiB cut point")
    else:
        if row["a_after"]["active_port"] is not None:
            errors.append("entry A remained enabled after cut")
        before, after = change["b_at_event"]["legs"][0], row["b_after"]["legs"][0]
        if any(after[k] <= before[k] for k in ("to_exit", "from_exit")):
            errors.append("no bidirectional B traffic after cut")
        if change["client_epoch"] != 1:
            errors.append("session had already left A before the cut")
    total = FILE_SIZE + app.get("header_bytes", 0)
    if (client["error"] or client["epoch"] != 2 or state["attachments"] != [1, 2]
            or state["terminal_reason"] != "origin_eof"
            or not (total == state["down_bytes"] == state["down_acked"] == client["downstream_delivered"])
            or not (len(REQUEST) == state["up_bytes"] == client["upstream_acked"])):
        errors.append("client and exit disagreed on final ownership, EOF or committed offsets")
    row.update(origin_connections=records, exit=state, outcome="continued" if not errors else "failed")


def _settled_snapshot(snapshot, continued):
    end = time.monotonic() + 4
    while True:
        snap = snapshot()
        if not continued or _origins(snap)[1]["terminal_reason"] is not None or time.monotonic() >= end:
            return snap
        time.sleep(0.05)


def _udp_bytes(routes):
    return {path: {direction: sum(leg[direction] for leg in route["legs"])
                   for direction in ("bytes_to_exit", "bytes_from_exit")}
            for path, route in routes.items()}


def _trial(args, directory, row, peer_factory, route_salt):
    password, token = secrets.token_urlsafe(32), secrets.token_bytes(32)
    file_trial = row["scenario"] == "file_cut"
    a_address, b_address = (args.server, args.port_a), (args.server, args.port_b)
    row["stage"] = "ssh_peer_start"
    with peer_factory(args, directory, password, token, file_bytes=FILE_SIZE if file_trial else None) as (ready, snapshot):
        peer = row["peer"] = _safe_ready(ready, file_trial, (args.port_a, args.port_b))
        row["stage"] = "udp_preflight"
        row["source_fingerprint_before"] = {"A": _selected_source(a_address, route_salt),
                                            "B": _selected_source(b_address, route_salt)}
        retries = row["startup_retries"] = []
        try:
            with client_paths(args.binary, directory, a_address, peer["target_port"], password,
                              standby_address=b_address, target_host=HOST, startup_retries=retries) as paths:
                (a, route_a), (b, route_b) = paths
                row["udp_after_startup"] = {"A": route_a.snapshot(), "B": route_b.snapshot()}
                for name, route in row["udp_after_startup"].items():
                    if any(route["legs"][0][direction] <= 0 for direction in ("to_exit", "from_exit")):
                        raise FieldError(f"missing authenticated two-way UDP traffic during ingress {name} startup")
                row["stage"] = "application"
                with SessionClient((a, b), directory, token, path_timeout=PATH_TIMEOUT, standby="warm") as client:
                    if file_trial:
                        def cut():
                            current = client.snapshot()
                            before = route_b.snapshot()
                            return {"a_at_event": route_a.snapshot(), "b_at_event": before, "cut": route_a(),
                                    "client_epoch": current["epoch"],
                                    "control_at_event": current["standby_control"]}

                        row["download"] = download(client.port, directory / "received.bin", FILE_SIZE,
                                                   FILE_SIZE // 4, APP_TIMEOUT, cut)
                        continued = row["download"]["eof"]
                    else:
                        with Probe(client.port, APP_TIMEOUT) as probe:
                            row.update(observe(probe, route_a, row["scenario"], standby=route_b, client=client))
                        continued = row["outcome"] == "continued"
                    row["stage"] = "peer_evidence"
                    snap = _settled_snapshot(snapshot, continued)
                    row["client"] = client.snapshot()
                row.update(a_after=route_a.snapshot(), b_after=route_b.snapshot())
                if file_trial:
                    _file_result(row, peer, snap)
                else:
                    records, row["exit"] = _origins(snap)
                    check_failover(row, records, allow_silent_duplex_reply=True)
                change = row["download"].get("route_change") if file_trial else None
                event = ({"A": change["a_at_event"], "B": change["b_at_event"]} if change else
                         {"A": row["route_before"], "B": row["b_before"]} if row.get("event_reached") else None)
                row["udp_payload_bytes"] = {"after_hysteria_startup": _udp_bytes(row["udp_after_startup"]),
                                            "at_event": _udp_bytes(event) if event else None,
                                            "end": _udp_bytes({"A": row["a_after"], "B": row["b_after"]})}
                row["source_fingerprint_after"] = {"A": _selected_source(a_address, route_salt),
                                                   "B": _selected_source(b_address, route_salt)}
                if row["source_fingerprint_before"] != row["source_fingerprint_after"]:
                    row["validation_errors"].append("the Windows-selected IPv4 route changed during the fixture")
                row["stage"] = "complete"
        except (OSError, ValueError, RuntimeError) as exc:
            # _launch embeds the transport log in its exceptions. Never copy it into the report.
            if row["stage"] == "udp_preflight" and not isinstance(exc, FieldError):
                path = next((p for p in ("client-a", "client-b") if p in str(exc)), "unknown path")
                raise FieldError(f"Hysteria startup failed on {path} ({type(exc).__name__}); check UDP reachability, TLS trust and ports") from None
            raise


def _save(report, output):
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=output.parent, delete=False, encoding="utf-8") as f:
        temporary = Path(f.name)
        try:
            json.dump(report, f, indent=2)
            f.write("\n")
        except BaseException:
            f.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def run(args, *, peer_factory=_ssh_peer):
    _ssh_command(args)
    args.server = str(ipaddress.IPv4Address(args.server))
    if args.port_a == args.port_b or not all(1 <= p <= 65535 for p in (args.port_a, args.port_b)):
        raise ValueError("specify two distinct UDP ports in 1..65535")
    if args.runs < 1:
        raise ValueError("runs must be positive")
    args.binary = args.binary.resolve() if args.binary else windows_asset()[0]
    if not args.binary.is_file():
        raise FileNotFoundError("Hysteria executable missing; pass --binary or run lab/fetch_hysteria.py")
    started = datetime.now(timezone.utc)
    output = args.output or ROOT / "results" / started.strftime(f"field-{args.network}-%Y%m%dT%H%M%SZ.json")
    route_salt = secrets.token_bytes(32)
    report = {"started_utc": started.isoformat(), "network_label": args.network,
              "topology": "two UDP ingress processes on one remote IPv4, one loopback session exit and origin",
              "client": {"os": platform.platform(), "python": platform.python_version(),
                         "hysteria_sha256": sha256_file(args.binary)},
              "settings": {"server": args.server, "udp_a": args.port_a, "udp_b": args.port_b, "runs": args.runs,
                           "standby": "warm", "path_timeout_seconds": PATH_TIMEOUT, "app_read_timeout_seconds": APP_TIMEOUT,
                           "confirm_floor_ms": DEFAULT_CONFIRM_FLOOR * 1000, "healthy_or_fault": SCENARIOS,
                           "udp_accounting": "cumulative forwarded UDP payload bytes per entry and direction",
                           "source_fingerprint": "UDP-selected local IPv4, salted per report; network label supplied by operator",
                           "hold_ms": 420, "file_bytes": FILE_SIZE, "file_cut_bytes": FILE_SIZE // 4,
                           "pre_frames": PRE_FRAMES, "post_frames": POST_FRAMES, "interval_seconds": INTERVAL},
              "trials": []}
    with tempfile.TemporaryDirectory(prefix="mist-field-") as tmp:
        directory = Path(tmp)
        make_cert(directory)
        blocked_stage = None
        for repetition in range(1, args.runs + 1):
            for scenario in SCENARIOS:
                row = {"run": repetition, "scenario": scenario, "started_utc": datetime.now(timezone.utc).isoformat(),
                       "validation_errors": []}
                if blocked_stage is not None:
                    row.update(outcome="not_run", stage=blocked_stage)
                    row["validation_errors"].append(f"shared preflight previously failed at {blocked_stage}")
                else:
                    try:
                        _trial(args, directory, row, peer_factory, route_salt)
                    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                        row["outcome"] = "harness_error"
                        detail = str(exc) if isinstance(exc, FieldError) else f"{type(exc).__name__} in {row.get('stage', 'setup')}"
                        row["validation_errors"].append(detail)
                        if row.get("stage") in ("ssh_peer_start", "udp_preflight"):
                            blocked_stage = row["stage"]
                report["trials"].append(row)
                _save(report, output)
                print(repetition, scenario, row["validation_errors"] or "ok", flush=True)
    print(f"Report: {output}")
    return not any(row["validation_errors"] for row in report["trials"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", required=True, help="known-host SSH config alias or user@host with noninteractive access")
    parser.add_argument("--server", required=True, help="IPv4 address of the test VPS reachable by UDP")
    parser.add_argument("--remote-dir", required=True, help="absolute POSIX directory containing the lab package")
    parser.add_argument("--remote-binary", required=True, help="absolute Hysteria executable path on the VPS")
    parser.add_argument("--port-a", type=int, required=True)
    parser.add_argument("--port-b", type=int, required=True)
    parser.add_argument("--network", required=True, choices=("home", "mobile"), help="label for the access already in use")
    parser.add_argument("--runs", type=int, default=3, help="repetitions of healthy, 420ms hold, cut A and file cut")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--binary", type=Path, help="local Windows Hysteria executable")
    args = parser.parse_args()
    try:
        success = run(args)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if not success:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
