"""Verify live revocation of one of two independent profiles using real curl and Hysteria 2."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from run_alpha_check import (CUT, HOST, Origin, file_sha256, require, start_curl, start_service,
                             stop_mist, wait_for, terminate)


ROOT = Path(__file__).resolve().parent
STREAMS = {f"/{name}.bin": hashlib.shake_256(name.encode()).digest(2 * 1024 * 1024)
           for name in ("friend", "owner")}
FRESH = b"fresh request reached the fixed origin\n"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        with self.server.lock:
            self.server.requests.append({"path": self.path, "connection": self.server.connections[self.connection]})
        body = STREAMS.get(self.path, FRESH)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.path in STREAMS:
            self.wfile.write(body[:CUT])
            self.server.release.wait()
            body = body[CUT:]
        try:
            self.wfile.write(body)
        except ConnectionError:
            pass  # The revoked stream can already be closed.

    def log_message(self, *args):
        pass


@contextmanager
def serve_origin():
    with Origin((HOST, 0), Handler) as server:
        server.lock = threading.Lock()
        server.connections = {}
        server.requests = []
        server.release = threading.Event()
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join()


def allocate_ports():
    # Reserve the entire set to prevent duplicates within each transport.
    with ExitStack() as stack:
        ports = []
        for kind in [socket.SOCK_STREAM] * 7 + [socket.SOCK_DGRAM] * 2:
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.bind((HOST, 0))
            ports.append(sock.getsockname()[1])
        return ports


def prefix_received(job, expected):
    process, path, _ = job
    require(process.poll() is None, "curl exited before revocation")
    return path.stat().st_size == CUT and path.read_bytes() == expected[:CUT]


def curl_result(job, route, *, denied=False):
    process, output, metrics = job
    # A curl timeout (28) or a failed connect to the local Mist client (7) cannot count as revocation.
    code = process.wait(10)
    status = 0 if denied else 200
    expected = STREAMS.get(route, FRESH)
    allowed_codes = (0,)
    if denied:
        expected, allowed_codes = b"", (52, 56)
    elif route == "/friend.bin":
        expected, allowed_codes = expected[:CUT], (18, 56)
    require(code in allowed_codes, f"curl {route} exited with {code}, expected {allowed_codes}")
    fields = metrics.read_text(encoding="utf-8", errors="replace").split()
    require(fields[-2:] == [f"{status:03}", "1"], f"Unexpected status or connection count for {route}")
    body = output.read_bytes()
    require(body == expected, f"Wrong response bytes for {route}")
    return {"path": route, "curl_exit": code, "http_status": status, "curl_connections": 1,
            "bytes": len(body), "expected_sha256": hashlib.sha256(expected).hexdigest(),
            "received_sha256": hashlib.sha256(body).hexdigest()}


def check(hysteria, bundle_dir, *, managed=True):
    curl = shutil.which("curl.exe" if os.name == "nt" else "curl")
    require(curl is not None, "curl executable missing")
    require(hysteria.is_file(), "Hysteria executable missing, supply --hysteria FILE")
    scripts = {role: bundle_dir / f"mist-{role}.pyz" if bundle_dir else ROOT / f"mist_{role}.py"
               for role in ("init", "access", "client", "exit")}
    require(all(p.is_file() for p in scripts.values()), "Missing Mist entry point")
    with tempfile.TemporaryDirectory(prefix="mist-access-") as scratch, serve_origin() as origin, ExitStack() as stack:
        tmp = Path(scratch)
        owner, exit_port, owner_a, owner_b, friend, friend_a, friend_b, udp_a, udp_b = allocate_ports()
        profiles = tmp / "profiles"
        exit_config = profiles / "exit" / "mist.json"
        directories = {"exit": profiles / "exit", "owner": profiles / "client", "friend": tmp / "friend"}

        def cli(role, *args):
            return subprocess.check_output([sys.executable, scripts[role], *map(str, args)], cwd=tmp,
                                           timeout=30)

        def mist(name, role, config):
            args = [sys.executable, "-u", scripts[role], "--config", config]
            if managed and role == "exit":
                args.extend(["--hysteria", hysteria])
            return start_service(stack, tmp, name, args,
                                 tmp, "READY " + role, mist=True)

        def begin(port, route):
            return start_curl(stack, curl, tmp, port, route)

        cli("init", *([] if managed else ["--legacy-shared-carriers"]), "--output", profiles, "--server", HOST, "--origin-port", origin.server_port,
            "--listen-port", owner, "--exit-port", exit_port, "--entry-a", owner_a, "--entry-b", owner_b,
            "--udp-a", udp_a, "--udp-b", udp_b)
        exit_process = mist("exit-initial", "exit", exit_config)
        issued = json.loads(cli("access", "issue", "--config", exit_config, "--name", "friend", "--output",
                                directories["friend"], "--server", HOST, "--listen-port", friend,
                                "--entry-a", friend_a, "--entry-b", friend_b, "--json"))
        require(issued == {"version": 1, "operation": "issue", "ok": True, "name": "friend", "status": "enabled"},
                "Unexpected issue response from the local access interface")

        # The managed exit restarts both UDP servers. Legacy mode keeps them external.
        services = []
        owner_forwards = []
        for profile, directory in directories.items():
            if managed and profile == 'exit':
                continue
            mode = "server" if profile == "exit" else "client"
            marker = "server up and running" if mode == "server" else "TCP forwarding listening"
            for label in ("a", "b"):
                services.append(start_service(stack, tmp, f"hy-{profile}-{label}",
                                              [hysteria, mode, "-c", f"hysteria-{label}.json"], directory, marker))
            if profile == "owner":
                owner_forwards.extend(services[-2:])
            if profile != "exit":
                services.append(mist(profile, "client", directory / "mist.json"))

        original_owner = begin(owner, "/owner.bin")
        original_friend = begin(friend, "/friend.bin")
        wait_for(lambda: prefix_received(original_owner, STREAMS["/owner.bin"]) and
                 prefix_received(original_friend, STREAMS["/friend.bin"]), "Both curl processes must receive a prefix")
        started = time.monotonic()
        revocation = json.loads(cli("access", "revoke", "--config", exit_config, "--name", "friend", "--json"))
        require(revocation == {"version": 1, "operation": "revoke", "ok": True, "name": "friend", "status": "revoked"},
                "Unexpected revoke response from the local access interface")
        revoked = curl_result(original_friend, "/friend.bin")
        disconnect_ms = round((time.monotonic() - started) * 1000, 1)
        denied = curl_result(begin(friend, "/friend-new"), "/friend-new", denied=True)
        fresh_owner = curl_result(begin(owner, "/owner-new"), "/owner-new")
        require(prefix_received(original_owner, STREAMS["/owner.bin"]), "Original owner stream closed during revoke")
        origin.release.set()
        complete_owner = curl_result(original_owner, "/owner.bin")

        carrier_denials = []

        def check_carriers(stage):
            for label in ("a", "b"):
                # A free TCP listener makes an address-in-use failure impossible.
                probe = json.loads((directories["friend"] / f"hysteria-{label}.json").read_text())
                probe["tcpForwarding"][0]["listen"] = "127.0.0.1:0"
                check = directories["friend"] / f"probe-{stage}-{label}.json"
                check.write_text(json.dumps(probe))
                proc = subprocess.run([hysteria, "client", "-c", check.name], cwd=directories["friend"],
                    env=dict(os.environ, HYSTERIA_DISABLE_UPDATE_CHECK="1"), capture_output=True, timeout=6)
                require(proc.returncode != 0 and b"authentication error" in proc.stderr.lower(),
                        "A fresh revoked carrier must receive an explicit authentication refusal")
                carrier_denials.append([stage, label])

        if managed:
            check_carriers("live")
        shutdown = stop_mist(exit_process)
        restarted = mist("exit-restarted", "exit", exit_config)
        if managed:
            # The restart destroys both QUIC connections. Recreate owner carriers
            # from the saved profile and explicitly test fresh friend credentials.
            for proc in owner_forwards:
                terminate(proc)
                services.remove(proc)
            for label in ("a", "b"):
                services.append(start_service(stack, tmp, f"owner-restart-{label}",
                                              [hysteria, "client", "-c", f"hysteria-{label}.json"],
                                              directories["owner"], "TCP forwarding listening"))
            check_carriers("after_restart")
        fresh_after_restart = curl_result(begin(owner, "/owner-after-restart"), "/owner-after-restart")
        denied_after_restart = curl_result(begin(friend, "/friend-after-restart"), "/friend-after-restart", denied=True)
        listing = json.loads(cli("access", "list", "--config", exit_config, "--json"))
        require(listing == {"version": 1, "operation": "list", "ok": True, "profiles": [
                {"name": "friend", "status": "revoked"}, {"name": "owner", "status": "enabled"}]},
                "Unexpected persisted list from the local access interface")
        require(all(p.poll() is None for p in [restarted, *services]), "A supporting service exited unexpectedly")
        with origin.lock:
            gets = list(origin.requests)
            accepts = len(origin.connections)
        expected = ["/owner.bin", "/friend.bin", "/owner-new", "/owner-after-restart"]
        require(accepts == len(expected) and sorted(r["path"] for r in gets) == sorted(expected)
                and len({r["connection"] for r in gets}) == accepts,
                "Origin must see one connection per allowed request and zero for both denials")
        return {
            "denied_carrier_logins": carrier_denials, "profile_carriers": managed, "passed": True, "finished_utc": datetime.now(timezone.utc).isoformat(),
            "topology": "loopback, two profile clients with two Hysteria 2 forwards each, two Hysteria 2 servers, one origin",
            "platform": platform.system(), "python": platform.python_version(),
            "curl_version": subprocess.check_output([curl, "--disable", "--version"], text=True, timeout=5).splitlines()[0],
            "hysteria_sha256": file_sha256(hysteria), "entry_points": "pyz" if bundle_dir else "source",
            "entry_point_sha256": {p.name: file_sha256(p) for p in scripts.values()},
            "access_interface": {"issue": issued, "revoke": revocation, "list_after_restart": listing},
            "verified_bytes_per_active_curl_before_revocation": CUT, "advertised_bytes_per_download": len(STREAMS["/owner.bin"]),
            "friend_disconnect_ms_from_revoke_command_start": disconnect_ms,
            "friend_closed_before_origin_released_tail": True,
            "friend_active": revoked, "friend_new": denied, "owner_active": complete_owner, "owner_new": fresh_owner,
            "exit_restart": {"shutdown": shutdown, "owner_new": fresh_after_restart, "friend_new": denied_after_restart},
            "origin_accepts": accepts, "origin_gets": gets,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    binary = "hysteria-windows-amd64.exe" if os.name == "nt" else "hysteria-linux-amd64"
    parser.add_argument("--legacy-shared-carriers", action="store_true")
    parser.add_argument("--hysteria", type=Path, default=ROOT / ".tools" / binary)
    parser.add_argument("--bundle-dir", type=Path, help="Directory with mist-{init,access,client,exit}.pyz")
    parser.add_argument("--output", type=Path, help="Write the verified JSON report here (default: stdout)")
    args = parser.parse_args()
    report = check(args.hysteria.resolve(), args.bundle_dir.resolve() if args.bundle_dir else None, managed=not args.legacy_shared_carriers)
    material = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(exist_ok=True, parents=True)
        args.output.write_text(material, encoding="utf-8")
        print(f"Passed. Report saved to {args.output}")
    else:
        print(material, end="")
