"""Check a real curl download across a carrier failure using the standalone Mist CLIs."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
CUT = 256 * 1024
BODIES = {
    "/before": b"before failover\n",
    "/overlap": b"independent request during download\n",
    "/file.bin": hashlib.shake_256(b"standalone Mist curl check v1").digest(2 * 1024 * 1024),
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def file_sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def wait_for(test, description, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := test():
            return value
        time.sleep(0.025)
    raise TimeoutError(description)


class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        with self.server.lock:
            record = {"connection": self.server.connections[self.connection], "path": self.path}
            self.server.requests.append(record)
        body = BODIES.get(self.path)
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.path == "/file.bin":
            self.wfile.write(body[:CUT])
            if not self.server.release.wait(35):
                return
            self.wfile.write(body[CUT:])
        else:
            self.wfile.write(body)

    def log_message(self, *args):
        pass


class Origin(ThreadingHTTPServer):
    def get_request(self):
        conn, address = super().get_request()
        with self.lock:
            self.connections[conn] = len(self.connections) + 1
        return conn, address


@contextmanager
def serve_origin():
    with Origin((HOST, 0), OriginHandler) as server:
        server.connections = {}
        server.requests = []
        server.release = threading.Event()
        server.lock = threading.Lock()
        worker = threading.Thread(target=server.serve_forever, args=(0.05,))
        worker.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            worker.join(2)


def allocate_ports(origin_port):
    # Hold all allocations until the complete set has been chosen.
    ports = []
    with ExitStack() as holders:
        for kind in [socket.SOCK_STREAM] * 4 + [socket.SOCK_DGRAM] * 2:
            while True:
                sock = holders.enter_context(socket.socket(socket.AF_INET, kind))
                sock.bind((HOST, 0))
                port = sock.getsockname()[1]
                if port != origin_port and port not in ports:
                    ports.append(port)
                    break
    return ports


def terminate(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(3)


@contextmanager
def watch_child(pid):
    # Hold the kernel's reference throughout the test, including cleanup. A recycled
    # PID must never let the fault injector interrupt an unrelated process.
    if os.name == "nt":
        import _winapi
        handle = _winapi.OpenProcess(_winapi.SYNCHRONIZE | 0x0001, False, pid)  # PROCESS_TERMINATE

        def alive():
            return _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT

        def cut():
            _winapi.TerminateProcess(handle, 1)

        close = _winapi.CloseHandle
    else:
        handle = os.pidfd_open(pid)

        def alive():
            return not select.select([handle], [], [], 0)[0]

        def cut():
            signal.pidfd_send_signal(handle, signal.SIGKILL)

        close = os.close
    try:
        yield alive, cut
    finally:
        try:
            if alive():
                cut()
                wait_for(lambda: not alive(), "Carrier cleanup timed out", 3)
        finally:
            close(handle)


def cleanup_service(proc, mist):
    if mist and proc.poll() is None:
        try:
            stop_mist(proc)
        except (OSError, subprocess.TimeoutExpired, RuntimeError):
            pass
    terminate(proc)


def start_service(stack, tmp, name, args, cwd, marker, *, mist=False):
    log_path = tmp / (name + ".log")
    env = dict(os.environ, HYSTERIA_DISABLE_UPDATE_CHECK="1", HYSTERIA_LOG_LEVEL="info")
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if mist else 0
    with log_path.open("wb") as log:
        proc = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT, creationflags=flags)
    stack.callback(cleanup_service, proc, mist)

    def ready():
        require(proc.poll() is None, f"{name} exited during startup (status {proc.returncode})")
        return marker in log_path.read_text(encoding="utf-8", errors="replace")

    wait_for(ready, f"{name} did not report readiness")
    return proc


def stop_mist(proc):
    require(proc.poll() is None, "Mist process exited before shutdown")
    if os.name == "nt":
        try:
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        except OSError:
            # Windows cannot deliver a console control event without a shared console.
            terminate(proc)
            return {"method": "TerminateProcess", "returncode": proc.returncode}
        method = "CTRL_BREAK_EVENT"
    else:
        proc.send_signal(signal.SIGTERM)
        method = "SIGTERM"
    code = proc.wait(12)
    require(code == 0, f"Mist shutdown via {method} returned {code}")
    return {"method": method, "returncode": code}


def start_curl(stack, curl, tmp, port, route):
    body = tmp / (route[1:] + ".body")
    metrics = tmp / (route[1:] + ".metrics")
    with body.open("wb") as dest, metrics.open("wb") as err:
        proc = subprocess.Popen([
            curl, "--disable", "--noproxy", "*", "--http1.1", "--fail", "--silent",
            "--show-error", "--no-buffer", "--max-time", "35", "--retry", "0",
            "--write-out", "%{stderr}%{http_code} %{num_connects}",
            f"http://{HOST}:{port}{route}",
        ], stdin=subprocess.DEVNULL, stdout=dest, stderr=err)
    stack.callback(terminate, proc)
    return proc, body, metrics


def finish_curl(job, route):
    proc, body, metrics = job
    code = proc.wait(40)
    require(code == 0, f"curl GET {route} exited with {code}")
    require(metrics.read_text().strip() == "200 1", f"curl GET {route} expected HTTP 200 on one connection")
    received = body.read_bytes()
    digest = hashlib.sha256(received).hexdigest()
    expected = hashlib.sha256(BODIES[route]).hexdigest()
    require(len(received) == len(BODIES[route]) and digest == expected, f"curl GET {route} body mismatch")
    return {"path": route, "http_status": 200, "curl_connections": 1, "curl_exit": code,
            "bytes": len(received), "expected_sha256": expected, "received_sha256": digest}


def attached(log, path):
    return re.findall(r"\bsession=(\d+) event=attached path=" + path + r"\b", log.read_text(errors="replace"))


def check(hysteria, bundle_dir, managed=False):
    curl = shutil.which("curl.exe" if os.name == "nt" else "curl")
    require(curl is not None, "curl executable missing")
    require(hysteria.is_file(), "Hysteria executable missing, supply --hysteria FILE")
    scripts = {name: bundle_dir / f"mist-{name}.pyz" if bundle_dir else ROOT / f"mist_{name}.py"
               for name in ("init", "client", "exit")}
    require(all(p.is_file() for p in scripts.values()), "Missing Mist entry point")
    with tempfile.TemporaryDirectory(prefix="mist-alpha-") as scratch, serve_origin() as origin, ExitStack() as stack:
        tmp = Path(scratch)
        profiles = tmp / "profiles"
        children = stack.enter_context(ExitStack())
        port = origin.server_port
        listen, exit_port, entry_a, entry_b, udp_a, udp_b = allocate_ports(port)
        init = subprocess.run([sys.executable, scripts["init"], "--output", profiles, "--server", HOST,
                               "--origin-port", str(port), "--listen-port", str(listen), "--exit-port", str(exit_port),
                               "--entry-a", str(entry_a), "--entry-b", str(entry_b),
                               "--udp-a", str(udp_a), "--udp-b", str(udp_b)],
                              cwd=tmp, capture_output=True, timeout=30)
        require(init.returncode == 0, f"Mist profile initialization exited with {init.returncode}")

        def mist(role):
            command = [sys.executable, "-u", scripts[role], "--config", profiles / role / "mist.json"]
            if managed:
                command += ["--hysteria", hysteria]
            return start_service(stack, tmp, "mist-" + role, command, tmp, "READY " + role, mist=True)

        def carrier(role, mode, path):
            name = f"hy2-{role}-{path}"
            marker = "server up and running" if mode == "server" else "TCP forwarding listening"
            return start_service(stack, tmp, name, [hysteria, mode, "-c", f"hysteria-{path}.json"],
                                 profiles / role, marker)

        def announced(role):
            log = (tmp / f"mist-{role}.log").read_text(errors="replace")
            mode = "server" if role == "exit" else "client"
            matches = re.findall(r"^READY carrier " + mode + r" ([AB]) pid=(\d+)$", log, re.MULTILINE)
            require(sorted(p for p, _ in matches) == ["A", "B"], f"Expected two {role} carrier PIDs")
            return {(role, path): int(pid) for path, pid in matches}

        exit_process = mist("exit")
        independent = {}
        if managed:
            pids = announced("exit")
            client = mist("client")
            pids.update(announced("client"))
        else:
            for role, mode in [("exit", "server"), ("client", "client")]:
                for path in ("A", "B"):
                    independent[role, path] = carrier(role, mode, path.lower())
            pids = {k: p.pid for k, p in independent.items()}
            client = mist("client")
        require(len(set(pids.values())) == 4, "Expected four independent carriers")
        carriers = {key: children.enter_context(watch_child(pid)) for key, pid in pids.items()}
        log = tmp / "mist-client.log"
        def begin(path):
            return start_curl(stack, curl, tmp, listen, path)

        first = finish_curl(begin("/before"), "/before")
        before = set(attached(log, "A"))
        require(len(before) == 1, "First request did not attach over A")
        download = begin("/file.bin")

        def prefix_received():
            require(download[0].poll() is None, "curl exited before carrier interruption")
            with download[1].open("rb") as f:
                return f.read(CUT) == BODIES["/file.bin"][:CUT]

        wait_for(prefix_received, "curl did not receive the verified prefix on A")
        ids = set(attached(log, "A")) - before
        require(len(ids) == 1, "Could not identify the file session on A")
        session = ids.pop()
        overlap = finish_curl(begin("/overlap"), "/overlap")
        require(not attached(log, "B"), "A session moved to B before the injected fault")
        primary_alive, cut_primary = carriers.pop(("client", "A"))
        require(primary_alive(), "Carrier A exited before the cut")
        cut_primary()
        wait_for(lambda: not primary_alive(), "Carrier A did not stop", 3)
        origin.release.set()
        resumed = finish_curl(download, "/file.bin")
        require(attached(log, "B") == [session], "The file session did not attach to B exactly once")

        def all_closed():
            events = log.read_text(errors="replace")
            closed = re.findall(r"\bsession=(\d+) event=terminal result=closed\b", events)
            return len(closed) == 3 and set(closed) == set(attached(log, "A"))

        wait_for(all_closed, "Client did not close all three sessions normally")
        with origin.lock:
            requests = list(origin.requests)
            accepts = len(origin.connections)
        require(accepts == 3 and len({x["connection"] for x in requests}) == 3 and
                [x["path"] for x in requests] == ["/before", "/file.bin", "/overlap"],
                "Origin expected one GET per accepted socket")
        require(all(alive() for alive, _ in carriers.values()), "A supporting carrier exited unexpectedly")
        shutdown = {"client": stop_mist(client), "exit": stop_mist(exit_process)}
        for p in independent.values():
            terminate(p)
        wait_for(lambda: all(not alive() for alive, _ in carriers.values()),
                 "Carriers remained alive after shutdown", 3)
        return {
            "passed": True, "finished_utc": datetime.now(timezone.utc).isoformat(),
            "topology": "localhost, two independent Hysteria 2 UDP server/client pairs, one fixed HTTP origin",
            "platform": platform.system(), "python": platform.python_version(),
            "entry_points": "pyz" if bundle_dir else "source",
            "entry_point_sha256": {path.name: file_sha256(path) for path in scripts.values()},
            "carrier_launcher": "Mist --hysteria" if managed else "external processes",
            "carriers_still_running_after_shutdown": 0,
            "curl_version": subprocess.check_output([curl, "--disable", "--version"], text=True,
                                                    timeout=5).splitlines()[0],
            "hysteria_sha256": file_sha256(hysteria),
            "fault": {"action": "terminated Hysteria client A before origin released remaining bytes",
                      "verified_curl_bytes_before_cut": CUT, "file_bytes_after_cut": resumed["bytes"] - CUT,
                      "same_session_paths": ["A", "B"], "session": int(session)},
            "curl": [first, resumed, overlap], "origin_accepts": accepts, "origin_gets": requests,
            "closed_client_sessions": 3, "mist_shutdown": shutdown,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default_binary = "hysteria-windows-amd64.exe" if os.name == "nt" else "hysteria-linux-amd64"
    parser.add_argument("--hysteria", type=Path, default=ROOT / ".tools" / default_binary)
    parser.add_argument("--bundle-dir", type=Path, help="Directory with mist-{init,client,exit}.pyz")
    parser.add_argument("--managed-carriers", action="store_true", help="Start carriers through Mist --hysteria")
    parser.add_argument("--output", type=Path, help="Write the verified JSON report here (default: stdout)")
    args = parser.parse_args()
    report = check(args.hysteria.resolve(), args.bundle_dir.resolve() if args.bundle_dir else None,
                   args.managed_carriers)
    material = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(exist_ok=True, parents=True)
        args.output.write_text(material, encoding="utf-8")
        print(f"Passed. Report saved to {args.output}")
    else:
        print(material, end="")
