"""Check eight parallel Windows session owners and their recovery workers with a real WSL exit."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import threading
from unittest.mock import patch
from zipfile import ZipFile

from lab.download import sha256_file
from lab.hy2 import client_paths
from lab.session_client import SessionClient
from lab.wsl_udp_bridge import GuestUDPBridge
from run_alpha_check import require
import run_multi_vm as rig


ROOT = Path(__file__).resolve().parent
SOURCES = ("lab/session_client.py", "lab/session_exit.py", "lab/shared_exit.py", "lab/session_wire.py",
           "run_multi_vm.py", "lab/vm_multi_exit.py", "lab/multi_vm_checks.py", "lab/hy2.py", "run_vm.py",
           "lab/wsl_udp_bridge.py", "lab/resource_sample.py", "lab/download.py", "lab/vm_exit.py",
           "lab/certs.py", "run_lab.py", "run_alpha_check.py", "run_parallel_recovery_check.py")


def guest(args, directory, password, seed):
    return rig.guest_controller(args, directory, password, {
        "sessions": args.clients, "seed": seed, "file_bytes": args.file_mib * 1024 ** 2, "prefix_bytes": 16384,
        "ttl": 15, "duration_seconds": args.seconds, "two_guest_carriers": True,
    })


def run_case(args, case):
    attachments, recovery_workers = {}, []
    bridges = []
    start = threading.Thread.start
    event = SessionClient._event

    def observe_start(thread, *a, **kw):
        if thread.name.startswith("mist-recovery"):
            recovery_workers.append(thread)
        return start(thread, *a, **kw)

    def observe_event(session, name, epoch, **kw):
        if name == "attached":
            attachments.setdefault(session, []).append((epoch, threading.current_thread()))
        return event(session, name, epoch, **kw)

    def paths(stack, binary, directory, peer, password):
        require(peer["udp_port_a"] != peer["udp_port"], "WSL needs two separate Hysteria servers")
        for port in (peer["udp_port_a"], peer["udp_port"]):
            bridges.append(stack.enter_context(GuestUDPBridge(args.distro, ROOT, peer["udp_host"], port)))
        a, b = [bridge.address for bridge in bridges]
        retries = []
        pair = stack.enter_context(client_paths(binary, directory, a, peer["target_port"], password,
                                                standby_address=b, target_host=peer["target_host"], startup_retries=retries))
        return pair, a, b, retries

    baseline = rig.snapshot(include_child_resources=True)
    with tempfile.TemporaryDirectory(prefix="mist-eight-pilot-") as tmp, ExitStack() as probes:
        directory = Path(tmp)
        rig.make_cert(directory)
        probes.enter_context(patch.object(SessionClient, "_event", observe_event))
        probes.enter_context(patch.object(threading.Thread, "start", observe_start))
        trial = rig.trial(args, directory, case, 20261125, guest_fixture=guest, path_fixture=paths)
    trial["resources_host_before"] = baseline
    trial["resources_host_after"] = rig.settled_resources(baseline)
    errors = rig.validate(trial, both_carriers_on_guest=True)
    require(not errors, f"{case} validation failed: {errors}")
    cut = case == "cut_a"
    require(len(attachments) == 8 and len({rows[0][1] for rows in attachments.values()}) == 8,
            "Expected eight independent original owners")
    require(len(recovery_workers) == (8 if cut else 0) and all(not t.is_alive() for t in recovery_workers),
            "Recovery workers must start exactly once per cut session and all terminate")
    recovered = set()
    for rows in attachments.values():
        require([epoch for epoch, _ in rows] == ([1, 2] if cut else [1]), "Unexpected owner transition")
        require(rows[0][1] not in recovery_workers and not rows[0][1].is_alive(), "Original worker did not terminate")
        if cut:
            resumed = rows[1][1]
            require(resumed in recovery_workers and resumed is not rows[0][1], "B must run in a fresh worker")
            recovered.add(resumed)
    require(len(recovered) == len(recovery_workers), "A recovery worker served multiple independent sessions")
    pool = trial["after"]["pool"]
    resource_keys = ("python_threads", "tcp_live", "udp_total")
    def resources(sample):
        return {**{name: sample[name] for name in resource_keys}, "child_processes": len(sample["child_processes"])}
    guest_versions = {name: trial["peer"]["environment"][name]
                      for name in ("os", "kernel", "python", "transport_version", "transport_sha256")}
    flows = trial["peer"]["flows"]
    return guest_versions, {
        "passed": True,
        "sessions_at_barrier": trial["before"]["pool"]["active_sessions"],
        "prepared_B_at_barrier": sum(c["standby_control"]["ready"] for c in trial["clients_before"]),
        "recovery_workers_started": len(recovery_workers), "recovery_workers_with_confirmed_B": len(recovered),
        "recovery_workers_alive_after_close": 0, "original_workers_joined": len(attachments),
        "pool_after": {name: pool[name] for name in ("sessions_created", "sessions_closed", "issued_sessions",
                                                     "active_sessions", "channels", "pending_bytes")},
        "normal_bidirectional_closes": pool["terminal_counts"]["stream_eof"],
        "origin_tcp_accepts": sum(len(o["connections"]) for o in trial["after"]["origins"]),
        "windows_resources": {"before": resources(baseline), "after": resources(trial["resources_host_after"])},
        "linux_resources": {"before": resources(trial["peer"]["resources_before"]),
                            "after": resources(trial["guest_stopped"]["resources_after"])},
        "udp_datagram_deltas": {label: {direction: counts[direction] for direction in ("to_exit", "from_exit")}
                                for label, counts in trial["route_counter_deltas"].items()},
        "flows": [{"index": f["index"], "expected_sha256": f["sha256"], "received_sha256": app["sha256"],
                   "bytes": app["bytes_received"], "prefix_before_event": app["bytes_at_event"],
                   "app_connections": app["app_connections"], "app_requests": app["requests"],
                   "normal_eof": app["eof"], "exit_attachments": trial["after"]["states"][f["token_id"]]["attachments"]}
                  for f, app in zip(flows, trial["apps"], strict=True)],
    }


def check(args):
    args.guest_dir = subprocess.check_output(["wsl.exe", "-d", args.distro, "--exec", "/bin/wslpath",
                                            "-a", str(ROOT)], text=True, timeout=15).strip()
    args.binary = args.binary.resolve()
    sources = {name: sha256_file(ROOT / name) for name in SOURCES}
    # Wire the evidence to the distributor's exact client implementation.
    with ZipFile(args.kit) as kit, ZipFile(BytesIO(kit.read("mist-client.pyz"))) as client:
        for name in ("lab/session_client.py", "lab/session_wire.py"):
            require(client.read(name) == (ROOT / name).read_bytes().replace(b"\r\n", b"\n"),
                    f"Packaged client does not match the tested source {name}")
    kit_digest = sha256_file(args.kit)
    rig.snapshot()
    cases = {}
    environment = None
    for case in ("healthy", "cut_a"):
        versions, cases[case] = run_case(args, case)
        require(environment is None or environment == versions, "Guest software changed between runs")
        environment = versions
        print(f"Passed {case} with eight parallel flows", flush=True)
    require(sources == {name: sha256_file(ROOT / name) for name in SOURCES} and kit_digest == sha256_file(args.kit),
            "Kit or source changed during the run")
    return {
        "passed": True, "finished_utc": datetime.now(timezone.utc).isoformat(),
        "windows": platform.platform(), "python": platform.python_version(), "linux": environment,
        "topology": "Windows apps, session clients and two Hysteria clients; two independent WSL stdio UDP bridges; "
                    "two Linux Hysteria servers, one SharedExit and eight separate Linux TCP origins",
        "fault": "drop both directions on the common A UDP relay after all eight prefixes and prepared B channels",
        "windows_hysteria_sha256": sha256_file(args.binary), "source_sha256": sources, "kit_sha256": kit_digest,
        "trials": cases,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", default="Mist-Multi-Lab")
    parser.add_argument("--binary", type=Path, default=ROOT / ".tools/hysteria-windows-amd64.exe")
    parser.add_argument("--guest-binary", default="/usr/local/bin/hysteria")
    parser.add_argument("--kit", type=Path, default=ROOT / "dist/mist-alpha.zip")
    parser.add_argument("--output", required=True, type=Path)
    options = parser.parse_args()
    options.clients, options.file_mib, options.seconds, options.deadline = 8, 1, 2, 25
    options.guest_ip = None
    result = check(options)
    options.output.parent.mkdir(parents=True, exist_ok=True)
    options.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
