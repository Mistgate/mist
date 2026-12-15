"""Verify one curl GET from the packaged Windows client to the packaged Linux exit in WSL2."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
from queue import Empty, Queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading

from run_alpha_check import (BODIES, CUT, ROOT, allocate_ports, attached, file_sha256,
                             finish_curl, require, serve_origin, start_curl, start_service,
                             stop_mist, wait_for, watch_child)
from lab.wsl_udp_bridge import GuestUDPBridge


PROFILE_FILES = ("mist.json", "access.sqlite3", "server.crt", "server.key", "carrier.crt", "carrier.key",
                 "hysteria-a.json", "hysteria-b.json")
ROUTE = "/file.bin"


def send(pipe, value):
    pipe.write(json.dumps(value) + "\n")
    pipe.flush()


def managed_children(stack, log, mode):
    matches = re.findall(r"^READY carrier " + mode + r" ([AB]) pid=(\d+)$",
                         log.read_text(errors="replace"), re.MULTILINE)
    require(sorted(path for path, pid in matches) == ["A", "B"], "Expected two managed carriers")
    return {path: stack.enter_context(watch_child(int(pid))) for path, pid in matches}


def linux_peer(args):
    os.umask(0o077)
    binary = Path(args.guest_hysteria)
    with tempfile.TemporaryDirectory(prefix="mist-alpha-") as tmp, serve_origin() as origin, ExitStack() as stack:
        directory = Path(tmp)
        watched = stack.enter_context(ExitStack())
        _, exit_port, _, _, udp_a, udp_b = allocate_ports(origin.server_port)
        send(sys.stdout, dict(event="origin", port=origin.server_port, exit_port=exit_port,
                              udp_a=udp_a, udp_b=udp_b))
        line = sys.stdin.readline(256 * 1024)
        if not line:
            return  # The host closed its control pipe before profile initialization.
        profile = json.loads(line)
        require(set(profile) == set(PROFILE_FILES), "Invalid exit profile files")
        for name in PROFILE_FILES:
            (directory / name).write_bytes(base64.b64decode(profile[name], validate=True))
        bundle = args.bundle_dir / "mist-exit.pyz"
        proc = start_service(stack, directory, "exit", [sys.executable, "-u", bundle, "--config",
                             directory / "mist.json", "--hysteria", binary], directory, "READY exit", mist=True)
        carriers = managed_children(watched, directory / "exit.log", "server")
        send(sys.stdout, {"event": "ready"})
        if sys.stdin.readline().strip() != "release":
            return
        origin.release.set()
        if sys.stdin.readline().strip() != "finish":
            return
        with origin.lock:
            requests = list(origin.requests)
            accepts = len(origin.connections)
        shutdown = stop_mist(proc)
        wait_for(lambda: all(not alive() for alive, cut in carriers.values()), "Linux carrier cleanup", 4)
        send(sys.stdout, dict(event="finished", requests=requests, accepts=accepts,
                              expected_sha256=hashlib.sha256(BODIES[ROUTE]).hexdigest(),
                              shutdown=shutdown, python=platform.python_version(), kernel=platform.release(),
                              exit_sha256=file_sha256(bundle), hysteria_sha256=file_sha256(binary)))


@contextmanager
def peer(args):
    base = ["wsl.exe", "-d", args.distro]
    guest_bundle = subprocess.check_output(
        base + ["--exec", "wslpath", "-a", str(args.bundle_dir)], text=True, timeout=10).strip()
    command = base + ["--cd", str(ROOT), "--exec", "/usr/bin/env",
                      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                      "python3", "-B", "-u", "run_alpha_wsl_check.py", "--guest",
                      "--guest-hysteria", args.guest_hysteria, "--bundle-dir", guest_bundle]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          encoding="utf-8", creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        lines = Queue()

        def read():
            for line in proc.stdout:
                lines.put(line)
            lines.put(None)

        reader = threading.Thread(target=read, daemon=True)
        reader.start()

        def receive(event):
            try:
                line = lines.get(timeout=25)
            except Empty:
                raise TimeoutError(f"Linux peer timed out before {event}") from None
            require(line, f"Linux peer exited before {event}")
            msg = json.loads(line)
            require(msg["event"] == event, f"Unexpected Linux peer state before {event}")
            return msg

        try:
            yield proc.stdin, receive
        finally:
            proc.stdin.close()
            try:
                proc.wait(20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(5)
            reader.join(3)


def check(args):
    curl = shutil.which("curl.exe")
    require(os.name == "nt" and curl and args.hysteria.is_file(), "Windows curl and Hysteria are required")
    with tempfile.TemporaryDirectory(prefix="mist-alpha-") as scratch, peer(args) as (pipe, receive), ExitStack() as stack:
        tmp = Path(scratch)
        watched = stack.enter_context(ExitStack())
        guest = receive("origin")
        listen, _, a, b, _, _ = allocate_ports(guest["port"])
        while guest["exit_port"] in (listen, a, b):
            listen, _, a, b, _, _ = allocate_ports(guest["port"])
        profiles = tmp / "profiles"
        init = args.bundle_dir / "mist-init.pyz"
        client = args.bundle_dir / "mist-client.pyz"
        subprocess.run([sys.executable, init, "--output", profiles, "--server", "127.0.0.1",
                        "--origin-port", str(guest["port"]), "--exit-port", str(guest["exit_port"]),
                        "--listen-port", str(listen), "--entry-a", str(a), "--entry-b", str(b),
                        "--udp-a", str(guest["udp_a"]), "--udp-b", str(guest["udp_b"])],
                       cwd=tmp, check=True, stdout=subprocess.DEVNULL, timeout=30)
        send(pipe, {name: base64.b64encode((profiles / "exit" / name).read_bytes()).decode("ascii")
                    for name in PROFILE_FILES})
        receive("ready")
        bridges = {}
        for label in ("a", "b"):
            bridge = stack.enter_context(GuestUDPBridge(args.distro, ROOT, "127.0.0.1", guest[f"udp_{label}"]))
            bridges[label] = bridge
            path = profiles / "client" / f"hysteria-{label}.json"
            carrier = json.loads(path.read_text())
            carrier["server"] = f"127.0.0.1:{bridge.port}"
            path.write_text(json.dumps(carrier), encoding="utf-8")
        proc = start_service(stack, tmp, "client", [sys.executable, "-u", client, "--config",
                             profiles / "client" / "mist.json", "--hysteria", args.hysteria],
                             tmp, "READY client", mist=True)
        log = tmp / "client.log"
        carriers = managed_children(watched, log, "client")
        job = start_curl(stack, curl, tmp, listen, ROUTE)

        def got_prefix():
            require(job[0].poll() is None, "curl exited before fault injection")
            return job[1].read_bytes() == BODIES[ROUTE][:CUT]

        wait_for(got_prefix, "curl did not receive the prefix through A")
        sessions = attached(log, "A")
        require(len(sessions) == 1 and not attached(log, "B"), "Expected one session on A before the cut")
        alive, cut = carriers["A"]
        require(alive(), "Client carrier A exited before the cut")
        cut()
        wait_for(lambda: not alive(), "Client carrier A did not exit", 3)
        pipe.write("release\n")
        pipe.flush()
        download = finish_curl(job, ROUTE)
        require(attached(log, "B") == sessions, "The same session must resume once through B")
        wait_for(lambda: f"session={sessions[0]} event=terminal result=closed" in log.read_text(),
                 "Missing normal close for the file session")
        require(carriers["B"][0](), "Client carrier B exited early")
        shutdown = stop_mist(proc)
        # Windows console-less hosts may terminate the parent directly.
        if shutdown["method"] == "TerminateProcess":
            watched.close()
        else:
            wait_for(lambda: not carriers["B"][0](), "Windows carrier cleanup", 4)
        pipe.write("finish\n")
        pipe.flush()
        result = receive("finished")
        require(result["requests"] == [{"connection": 1, "path": ROUTE}] and result["accepts"] == 1,
                "Linux origin must see exactly one GET on one TCP connection")
        require(download["received_sha256"] == result["expected_sha256"], "Linux origin SHA-256 differs")
        datagrams = {label: bridge.snapshot()["counters"] for label, bridge in bridges.items()}
        require(all(c["to_server"] and c["from_server"] and not c["flow_limit"] for c in datagrams.values()),
                "Expected both WSL bridges to carry datagrams in both directions")
        return {
            "passed": True, "finished_utc": datetime.now(timezone.utc).isoformat(),
            "topology": "Windows curl and Mist client; two independent Hysteria 2 UDP pairs using local WSL stdio bridges; Linux Mist exit and gated HTTP origin",
            "carrier_destination": "each Windows Hysteria server address set to its bridge loopback port; Linux carriers bind loopback",
            "bridge_datagrams": datagrams,
            "entry_points": "pyz", "carrier_launcher": "Mist --hysteria",
            "entry_point_sha256": {p.name: file_sha256(p) for p in (init, client)} | {"mist-exit.pyz": result["exit_sha256"]},
            "windows": {"python": platform.python_version(), "hysteria_sha256": file_sha256(args.hysteria),
                        "curl_version": subprocess.check_output([curl, "--disable", "--version"], text=True, timeout=5).splitlines()[0]},
            "linux": {"python": result["python"], "kernel": result["kernel"], "hysteria_sha256": result["hysteria_sha256"]},
            "fault": {"action": "terminated Windows Hysteria client A while origin held the suffix",
                      "verified_curl_bytes_before_cut": CUT, "file_bytes_after_cut": download["bytes"] - CUT,
                      "same_session_paths": ["A", "B"], "session": int(sessions[0])},
            "curl": download, "origin_sha256": result["expected_sha256"],
            "origin_accepts": result["accepts"], "origin_gets": result["requests"],
            "mist_shutdown": {"client": shutdown, "exit": result["shutdown"]},
            "carriers_still_running_after_shutdown": 0,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", default="Mist-Multi-Lab")
    parser.add_argument("--hysteria", type=Path, default=ROOT / ".tools" / "hysteria-windows-amd64.exe")
    parser.add_argument("--guest-hysteria", default="/usr/local/bin/hysteria")
    parser.add_argument("--bundle-dir", type=Path, default=ROOT / "dist")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--guest", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.bundle_dir = args.bundle_dir.resolve()
    if args.guest:
        linux_peer(args)
    else:
        args.hysteria = args.hysteria.resolve()
        report = json.dumps(check(args), indent=2) + "\n"
        if args.output:
            args.output.write_text(report, encoding="utf-8")
            print(f"Passed. Report saved to {args.output}")
        else:
            print(report, end="")
