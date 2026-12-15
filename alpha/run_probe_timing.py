"""Time one cold and one prepared standby status request without truncating either at 100 ms."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time

from lab.certs import make_cert
from lab.fetch_hysteria import windows_asset
from lab.hy2 import HOST, LINK_PROFILES
from lab.session_wire import CONTROL_ALPN, RESUME_ALPN, recv_msg, send_msg
from run_lab import ROOT
from run_vm import guest, split_paths


def timed_tls(stack, port, context):
    started = time.monotonic()
    raw = stack.enter_context(socket.create_connection((HOST, port), 3))
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    connected = time.monotonic()
    channel = stack.enter_context(context.wrap_socket(raw, server_hostname="localhost"))
    ready = time.monotonic()
    return channel, {"local_tcp_ms": ms(started, connected), "tls_via_ingress_ms": ms(connected, ready)}


def ms(start, end):
    return round(1000 * (end - start), 3)


def measure(args, directory, contexts, profile, run):
    password, token = secrets.token_urlsafe(32), secrets.token_bytes(32)
    with guest(args, directory, password, token, False) as (peer, snapshot), ExitStack() as stack:
        paths, _, _, retries = split_paths(stack, args.binary, directory, peer, password)
        for name, (_, route) in zip(("A", "B"), paths):
            route.set_link_profile(profile, args.link_seed + run - 1, name)
        (a, _), (b, route_b) = paths
        owner, _ = timed_tls(stack, a, contexts[RESUME_ALPN])
        send_msg(owner, "o", 1, 0, 0, token)
        if recv_msg(owner) != ("K", 1, 0, 0, b""):
            raise ValueError("A did not open the session")
        rows = {}
        order = ("cold", "warm") if run % 2 else ("warm", "cold")
        for marker, mode in enumerate(order, start=1):
            alpn = CONTROL_ALPN if mode == "warm" else RESUME_ALPN
            with ExitStack() as probe:
                began = time.monotonic()
                channel, row = timed_tls(probe, b, contexts[alpn])
                if channel.selected_alpn_protocol() != alpn:
                    raise ValueError("missing negotiated protocol")
                if mode == "warm":
                    hello = time.monotonic()
                    send_msg(channel, "H", 1, 0, 0, token)
                    if recv_msg(channel) != ("J", 1, 0, 0, b""):
                        raise ValueError("B did not accept the standby")
                    row["standby_auth_ms"] = ms(hello, time.monotonic())
                query = time.monotonic()
                send_msg(channel, "Q", 1, marker, 0, token)
                if recv_msg(channel) != ("S", 1, 0, 0, b""):
                    raise ValueError("invalid B status")
                done = time.monotonic()
                row["status_roundtrip_ms"] = ms(query, done)
                row["on_demand_ms"] = ms(query if mode == "warm" else began, done)
                rows[mode] = row
            if recv_msg(owner) != ("V", 1, marker, 0, b""):
                raise ValueError("reverse proof did not arrive on the current owner")
        state = snapshot()["exit"]
        if state["attachments"] != [1] or state["standby_opens"] != 1 or state["standby_queries"] != 1:
            raise ValueError("wrong owner or standby counters")
        send_msg(owner, "C", 1, 0, 0)
        return {"profile": profile, "run": run, "seed": args.link_seed + run - 1, "modes": rows,
                "link": route_b.link_snapshot(), "peer": peer, "startup_retries": retries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", required=True)
    parser.add_argument("--guest-ip")
    parser.add_argument("--guest-binary", default="/usr/local/bin/hysteria")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--link-seed", type=int, default=20261112)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("positive --runs required")
    args.binary = args.binary.resolve() if args.binary else windows_asset()[0]
    args.guest_dir = subprocess.check_output(
        ["wsl.exe", "-d", args.distro, "--exec", "wslpath", "-a", str(ROOT)], encoding="utf-8", timeout=30
    ).strip()
    now = datetime.now(timezone.utc)
    profiles = ("regional", "variable")
    report = {"started_utc": now.isoformat(), "profiles": {p: LINK_PROFILES[p] for p in profiles},
              "timeout_per_socket_operation_seconds": 3, "runs": args.runs, "trials": []}
    with tempfile.TemporaryDirectory(prefix="mist-probe-") as tempdir:
        directory = Path(tempdir)
        cert, _ = make_cert(directory)
        contexts = {}
        for alpn in (RESUME_ALPN, CONTROL_ALPN):
            ctx = ssl.create_default_context(cafile=str(cert))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.set_alpn_protocols([alpn])
            contexts[alpn] = ctx
        for run in range(1, args.runs + 1):
            for profile in profiles:
                try:
                    row = measure(args, directory, contexts, profile, run)
                except (OSError, RuntimeError, ValueError) as exc:
                    row = {"profile": profile, "run": run, "error": str(exc)}
                report["trials"].append(row)
                print(run, profile, row.get("error") or row["modes"], flush=True)
    output = args.output or ROOT / "results" / now.strftime("probe-%Y%m%dT%H%M%S%fZ.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=output.parent, delete=False, encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    Path(f.name).replace(output)
    if any("error" in row for row in report["trials"]):
        raise SystemExit("diagnostic failures recorded in the report")


if __name__ == "__main__":
    main()
