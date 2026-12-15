"""Measure Windows client -> two Hysteria paths -> Linux (WSL2) exit and origin."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
from queue import Empty, Queue
import secrets
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone

from lab.certs import make_cert
from lab.fetch_hysteria import windows_asset
from lab.hy2 import HOST, LINK_PROFILES, client_paths, server_at
from lab.probe import Probe
from lab.session_client import DEFAULT_CONFIRM_FLOOR, SessionClient
from run_lab import (FAILOVER, INTERVAL, MEASURED_FAULTS, POST_FRAMES, PRE_FRAMES, ROOT, add_suite_arguments,
                     check_failover, check_origin, check_saved_trials, client_settings, measured_trial,
                     observe, record_links, resolve_suite, standby_settings, trial_order)


def write_line(stream, value):
    stream.write(json.dumps(value, separators=(",", ":")) + "\n")
    stream.flush()


@contextmanager
def guest(args, directory, password, token, plain, *, file_bytes=None, drop_first_resume_reply=False):
    cmd = ["wsl.exe", "-d", args.distro, "--cd", args.guest_dir, "--exec",
           "python3", "-B", "-u", "-m", "lab.vm_exit", "--binary", args.guest_binary]
    kwargs = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8",
                  cwd=ROOT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    with tempfile.TemporaryFile(mode="w+b") as errors, subprocess.Popen(cmd, stderr=errors, **kwargs) as proc:
        messages = Queue()

        def read_output():
            try:
                for line in proc.stdout:
                    messages.put(line)
            finally:
                messages.put(None)

        reader = threading.Thread(target=read_output, name="vm-control")
        reader.start()

        def receive(event, timeout):
            try:
                line = messages.get(timeout=timeout)
            except Empty:
                raise TimeoutError(f"Linux peer did not send {event}") from None
            if line is None:
                errors.seek(0)
                raise RuntimeError("Linux peer exited: " + errors.read()[-2000:].decode("utf-8", "replace"))
            msg = json.loads(line)
            if msg.get("event") != event:
                raise RuntimeError(f"unexpected Linux peer response: {msg.get('event')!r}")
            return msg

        def snapshot():
            write_line(proc.stdin, "snapshot")
            return receive("snapshot", 5)

        try:
            request = {
                "bind_host": args.guest_ip, "plain": plain, "split_entries": True, "password": password,
                "token": token.hex(), "certificate": (directory / "server.crt").read_text(),
                "private_key": (directory / "server.key").read_text(),
            }
            if file_bytes is not None:
                request.update(file_bytes=file_bytes, drop_first_resume_reply=drop_first_resume_reply)
            write_line(proc.stdin, request)
            ready = receive("ready", 30)
            yield ready, snapshot
        finally:
            # EOF on the control pipe also releases the Linux child processes on errors.
            try:
                proc.stdin.close()
            except BrokenPipeError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            reader.join(timeout=5)


def split_paths(stack, binary, directory, peer, password):
    target = peer["target_host"]
    address_b = (peer["udp_host"], peer["udp_port"])
    port_a = stack.enter_context(server_at(
        binary, directory, HOST, None, peer["target_port"], password, target_host=target
    ))
    address_a = (HOST, port_a)
    retries = []
    paths = stack.enter_context(client_paths(
        binary, directory, address_a, peer["target_port"], password,
        standby_address=address_b, target_host=target, startup_retries=retries
    ))
    return paths, address_a, address_b, retries


def trial(args, directory, scenario, policy="adaptive", *, link_report=None):
    plain = scenario in ("control", "entry_loss")
    if link_report is None:
        link_report = {"name": args.link_profile, "seed": args.link_seed}
    password = secrets.token_urlsafe(32)
    token = secrets.token_bytes(32)
    with guest(args, directory, password, token, plain) as (peer, snapshot):
        with ExitStack() as stack:
            # A runs on Windows. B and the authoritative TCP session live on Linux.
            paths, address_a, address_b, startup_retries = split_paths(stack, args.binary, directory, peer, password)
            (a, cut_a), (b, route_b) = paths
            stack.enter_context(record_links(paths, link_report))
            if plain:
                with Probe(a, args.deadline) as main, Probe(b, args.deadline) as witness:
                    witness_id = witness.exchange(0)
                    report = observe(main, cut_a, scenario, standby=route_b)
                    if witness.exchange(1) != witness_id or witness_id == report["main_origin_id"]:
                        raise RuntimeError("independent B stream failed")
                    report.update(witness_origin_id=witness_id, witness_before_and_after_ok=True)
            else:
                with SessionClient((a, b), directory, token, path_timeout=args.path_timeout,
                                   confirm_floor=args.confirm_ms / 1000, **client_settings(policy)) as client:
                    with Probe(client.port, args.deadline) as main:
                        report = observe(main, cut_a, scenario, standby=route_b, client=client,
                                         profile_phases=policy in ("cold", "warm"))
                    end = time.monotonic() + args.deadline
                    while (report["outcome"] == "continued" and snapshot()["exit"]["terminal_reason"] is None
                           and time.monotonic() < end):
                        time.sleep(0.01)
                    report["client"] = client.snapshot()
            result = snapshot()
            report.update(peer=peer, exit=result["exit"], startup_retries=startup_retries, link_profile=link_report,
                          ingress_a={"os": "Windows", "udp": address_a},
                          ingress_b={"os": "Linux", "udp": address_b})
            if scenario in MEASURED_FAULTS:
                check_failover(report, result["origin_connections"], peer)
                return report
            check_origin(report, result["origin_connections"], 2 if plain else 1)
            if plain:
                by_id = {r["connection_id"]: r["peer_ip"] for r in result["origin_connections"]}
                if (by_id[report["main_origin_id"]] != peer["windows_peer"]
                        or by_id[report["witness_origin_id"]] != peer["udp_host"]):
                    raise RuntimeError("Linux origin did not observe the expected sources via A and B")
            if not plain and report["outcome"] == "continued":
                state = report["exit"]
                expected = [1, 2] if scenario == "mist_entry_loss" else [1]
                sources = [peer["windows_peer"], peer["udp_host"]][:len(expected)]
                if (state["attachments"] != expected or state["terminal_reason"] != "client_close"
                        or state["attach_sources"] != sources
                        or state["down_acked"] != state["down_bytes"]
                        or report["client"]["downstream_delivered"] != state["down_acked"]
                        or report["client"]["upstream_acked"] != state["up_bytes"]):
                    raise RuntimeError("client and Linux exit disagree on final stream state")
                if scenario == "mist_entry_loss":
                    before, after = report["b_before"]["legs"][0], report["b_after"]["legs"][0]
                    if any(after[k] <= before[k] for k in ("to_exit", "from_exit")):
                        raise RuntimeError("no two-way traffic on B")
            return report


def run(args):
    args.binary = args.binary.resolve() if args.binary else windows_asset()[0]
    guest_path = subprocess.check_output(
        ["wsl.exe", "-d", args.distro, "--exec", "wslpath", "-a", str(ROOT)],
        encoding="utf-8", cwd=ROOT, timeout=30,
    ).strip()
    if not guest_path.startswith("/"):
        raise RuntimeError("could not find shared project directory in WSL2")
    args.guest_dir = guest_path
    with args.binary.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    report = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "host": {"os": platform.platform(), "python": platform.python_version(), "hysteria_sha256": digest},
        "topology": "Windows client and Hysteria ingress A; Hysteria ingress B, fixed mist exit and TCP origin in a separate WSL2 Linux kernel",
        "settings": {
            "runs": args.runs, "path_timeout": args.path_timeout, "deadline": args.deadline,
            "confirm_ms": args.confirm_ms,
            "link_profile": {"name": args.link_profile, **LINK_PROFILES[args.link_profile],
                             "base_seed": args.link_seed, "seed_rule": "base_seed + run - 1",
                             "directions": "independent A/B and to_exit/from_exit; FIFO by arrival per direction",
                             "sampling_window": "after both Hysteria clients are ready through trial teardown"},
            "suite": args.suite, "policy": args.policy or ("paired" if args.suite == "failover" else "adaptive"),
            "scenarios": (args.scenario or list(FAILOVER)) if args.suite == "failover" else
                         ["control", "entry_loss", "mist_control", "mist_entry_loss"],
            "pre_frames": PRE_FRAMES, "post_frames": POST_FRAMES, "between_frames_seconds": INTERVAL,
            **standby_settings(args),
        },
        "trials": [],
    }
    with tempfile.TemporaryDirectory(prefix="mist-vm-") as tmp:
        directory = Path(tmp)
        make_cert(directory)
        for repetition in range(args.runs):
            standard = ("control", "entry_loss", "mist_control", "mist_entry_loss")
            for scenario, policy in trial_order(standard, args.suite, args.policy, repetition, args.scenario,
                                                args.standby_mode):
                link = {"name": args.link_profile, "seed": args.link_seed + repetition}
                result = measured_trial(
                    lambda: trial(args, directory, scenario, policy, link_report=link), scenario, policy, repetition
                )
                # Preserve counters even if the warmup or a subsequent app exchange failed.
                result["link_profile"] = link
                if args.suite == "standby":
                    result["phase"] = args.phase
                report["trials"].append(result)
    target = args.output or ROOT / "results" / datetime.now(timezone.utc).strftime("vm-%Y%m%dT%H%M%S%fZ.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=target.parent, delete=False, encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
    os.replace(file.name, target)
    print(f"Report: {target}")
    check_saved_trials(report["trials"])
    for result in report["trials"]:
        if result["scenario"] == "entry_loss":
            if (result["outcome"] != "deadline" or result["error"]["sequence"] != PRE_FRAMES
                    or result["verified_main_sequences"] != list(range(PRE_FRAMES))):
                raise SystemExit("Unexpected outcome in the plain transport fault control; inspect the report.")
        elif result["outcome"] != "continued":
            raise SystemExit("Unexpected failure; inspect the report.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", required=True, help="existing WSL2 distribution with python3 and Hysteria")
    parser.add_argument("--guest-ip", help="optional guest IPv4 address to bind")
    parser.add_argument("--guest-binary", default="/usr/local/bin/hysteria")
    parser.add_argument("--binary", type=Path, help="Windows Hysteria executable")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--deadline", type=float, default=10)
    parser.add_argument("--path-timeout", type=float, default=0.6)
    add_suite_arguments(parser)
    parser.add_argument("--confirm-ms", type=float, default=DEFAULT_CONFIRM_FLOOR * 1000,
                        help="adaptive confirmation floor in milliseconds")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    resolve_suite(parser, args)
    if args.runs < 1 or not 0 < args.deadline <= 300 or not 0 < args.path_timeout <= 300 or not 0 < args.confirm_ms <= 300000:
        parser.error("use a positive run count and finite positive timing budgets up to 300 seconds")
    run(args)
