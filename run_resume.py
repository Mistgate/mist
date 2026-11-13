"""Download one deterministic file from a Linux guest while failing over from Windows A to Linux B."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import secrets
import subprocess
import tempfile

from lab.certs import make_cert
from lab.download import DEFAULT_SIZE, REQUEST, download, sha256_file
from lab.fetch_hysteria import windows_asset
from lab.session_client import SessionClient
from run_lab import ROOT
from run_vm import guest, split_paths


SCENARIOS = ("healthy", "cut_a", "cut_a_lost_resume_reply")


def validate(trial):
    errors = []
    app, peer, client, exit_state = (trial[k] for k in ("download", "peer", "client", "exit"))
    size = peer["file"]["size"]
    origin = trial["origin_connections"]
    fault = trial["scenario"] != "healthy"
    lost = trial["scenario"] == "cut_a_lost_resume_reply"
    if (len(origin) != 1 or origin[0]["requests"] != 1 or not origin[0]["complete"]
            or origin[0]["body_bytes_sent"] != size):
        errors.append("the Linux file origin did not serve the complete fixture on one accepted socket")
    if (app["error"] or app["app_connections"] != 1 or app["requests"] != 1 or not app["eof"]
            or app["bytes_received"] != size or app["sha256"] != peer["file"]["sha256"]):
        errors.append("single-socket download, EOF, size or file SHA-256 disagrees with Linux")
    if app["bytes_at_event"] != size // 4 or app["first_byte_after_event_ms"] is None:
        errors.append("download did not make progress on both sides of the fault point")
    total = size + app.get("header_bytes", 0)
    if (exit_state["terminal_reason"] != "origin_eof" or client["error"] or
            not (client["downstream_delivered"] == exit_state["down_bytes"] == exit_state["down_acked"] == total)
            or not (client["upstream_acked"] == exit_state["up_bytes"] == len(REQUEST))):
        errors.append("client and exit disagree about the completed HTTP byte stream")
    epochs = [1, 2] if fault else [1]
    sources = [peer["windows_peer"], peer["udp_host"]] if fault else [peer["windows_peer"]]
    if exit_state["attachments"] != epochs or exit_state["attach_sources"] != sources or client["epoch"] != epochs[-1]:
        errors.append("unexpected epochs or ingress source address at the Linux exit")
    replies = exit_state["resume_replies"]
    actions = [r["action"] for r in replies]
    if actions != (["suppressed", "sent"] if lost else ["sent"] if fault else []):
        errors.append("exit attachment confirmation evidence differs from the selected fault")
    if (exit_state["resume_rebinds"] != int(lost) or client["resume_retries"] != int(lost)
            or client["resume_attempts"] != int(fault) + int(lost)):
        errors.append("unexpected number of B attachment attempts or physical rebinds")
    if lost and exit_state["resume_rebind_source"] != peer["udp_host"]:
        errors.append("the confirmation retry did not arrive via the Linux ingress")
    if fault:
        if trial["a_after"]["active_port"] is not None:
            errors.append("ingress A was not disabled")
        change = app.get("route_change")
        if change:
            start, end = change["b_at_event"]["legs"][0], trial["b_after"]["legs"][0]
            if any(end[k] <= start[k] for k in ("to_exit", "from_exit")):
                errors.append("no two-way UDP traffic on B after cutting A")
        if replies:
            offset = replies[0]["down_acked"]
            trial["response_bytes_after_resume"] = total - offset
            if (not 0 < offset < total or any(r["committed_epoch"] != 2 or r["source"] != peer["udp_host"]
                    or r["down_acked"] != offset or r["up_accepted"] != len(REQUEST) for r in replies)):
                errors.append("B confirmation was not committed mid-file at a stable stream offset")
    return errors


def trial(args, directory, scenario, repetition):
    password, token = secrets.token_urlsafe(32), secrets.token_bytes(32)
    size = args.file_mib * 1024 * 1024
    with guest(args, directory, password, token, False, file_bytes=size,
               drop_first_resume_reply=scenario == "cut_a_lost_resume_reply") as (peer, snapshot), ExitStack() as stack:
        paths, address_a, address_b, retries = split_paths(stack, args.binary, directory, peer, password)
        (a, route_a), (b, route_b) = paths
        with SessionClient((a, b), directory, token, path_timeout=args.path_timeout) as client:
            def event():
                return {"cut": route_a() if scenario != "healthy" else None, "b_at_event": route_b.snapshot()}

            dest = directory / f"received-{repetition}-{scenario}.bin"
            app = download(client.port, dest, size, size // 4, args.deadline, event)
        result = {"run": repetition, "scenario": scenario, "peer": peer, "download": app,
                  "client": client.snapshot(), "startup_retries": retries,
                  "ingress_a": {"os": "Windows", "udp": address_a}, "ingress_b": {"os": "Linux", "udp": address_b},
                  "a_after": route_a.snapshot(), "b_after": route_b.snapshot(), **snapshot()}
        result.pop("event")
        result["validation_errors"] = validate(result)
        return result


def run(args):
    args.binary = args.binary.resolve() if args.binary else windows_asset()[0]
    args.guest_dir = subprocess.check_output(["wsl.exe", "-d", args.distro, "--exec", "wslpath", "-a", str(ROOT)],
                                             encoding="utf-8", timeout=30).strip()
    if not args.guest_dir.startswith("/"):
        raise RuntimeError("could not resolve the workspace in WSL2")
    started = datetime.now(timezone.utc)
    report = {"started_utc": started.isoformat(),
              "topology": "Windows file client and A; Linux WSL2 ingress B, session exit and HTTP file origin",
              "host": {"os": platform.platform(), "python": platform.python_version(),
                       "transport_sha256": sha256_file(args.binary)},
              "settings": {"runs": args.runs, "file_mib": args.file_mib, "cut_fraction": 0.25,
                           "path_timeout_seconds": args.path_timeout, "read_timeout_seconds": args.deadline},
              "trials": []}
    with tempfile.TemporaryDirectory(prefix="mist-downloads-") as tmp:
        directory = Path(tmp)
        make_cert(directory)
        for repetition in range(1, args.runs + 1):
            for scenario in SCENARIOS:
                try:
                    result = trial(args, directory, scenario, repetition)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    result = {"run": repetition, "scenario": scenario,
                              "validation_errors": [f"{type(exc).__name__}: {exc}"]}
                report["trials"].append(result)
                print(repetition, scenario, result["validation_errors"] or "ok", flush=True)
    target = args.output or ROOT / "results" / started.strftime("download-%Y%m%dT%H%M%S%fZ.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=target.parent, delete=False, encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    os.replace(f.name, target)
    print(f"Report: {target}")
    if any(row["validation_errors"] for row in report["trials"]):
        raise SystemExit("file benchmark validation failed; all outcomes are saved")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", required=True)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--guest-binary", default="/usr/local/bin/hysteria")
    parser.add_argument("--guest-ip")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--file-mib", type=int, default=DEFAULT_SIZE // (1024 * 1024))
    parser.add_argument("--path-timeout", type=float, default=0.6)
    parser.add_argument("--deadline", type=float, default=10, help="per-read timeout on the application socket")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.runs < 1 or not 2 <= args.file_mib <= 64:
        parser.error("use positive repetitions and a 2–64 MiB fixture")
    if not all(math.isfinite(t) and 0 < t <= 300 for t in (args.deadline, args.path_timeout)):
        parser.error("use positive timeouts of at most 300 seconds")
    run(args)
