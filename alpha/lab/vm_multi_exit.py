"""One Linux shared exit and Hysteria B for gated concurrent downloads, controlled over JSON lines."""

import argparse
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import socket
import socketserver
import sys
import tempfile
import threading
import time

from .download import sha256_file
from .hy2 import server_at
from .resource_sample import snapshot as resources
from .shared_exit import SharedExit
from .vm_exit import default_route, environment, guest_address


BLOCK = 32 * 1024


def _emit(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


class ObservedSharedExit(SharedExit):
    """Keep at most one final state per provisioned token for this single fixed-size trial."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._observed_lock = threading.Lock()
        self._final_states = {}

    def _retire(self, entry, *, expected_state=None, preserve_grant=False):
        with self._lock:
            state = entry.session
            retain = (self._entries.get(entry.token) is entry and not entry.disposing
                      and state is not None and not entry.channels and not preserve_grant
                      and (expected_state is None or state is expected_state))
        if retain:
            saved = state.snapshot()
            if saved["terminal_reason"] is None and self.stopping.is_set():
                saved["terminal_reason"] = "shutdown"
            key = hashlib.sha256(entry.token).hexdigest()[:16]
            with self._observed_lock:
                if key not in self._final_states and len(self._final_states) >= self.max_sessions:
                    raise RuntimeError("trial final-state capacity exceeded")
                self._final_states[key] = saved
        super()._retire(entry, expected_state=expected_state, preserve_grant=preserve_grant)

    def states(self):
        with self._lock:
            live = [(hashlib.sha256(entry.token).hexdigest()[:16], entry.session)
                    for entry in self._entries.values() if entry.session is not None]
        with self._observed_lock:
            result = {key: value.copy() for key, value in self._final_states.items()}
        result.update((key, state.snapshot()) for key, state in live)
        return result


class _FileHandler(socketserver.BaseRequestHandler):
    def handle(self):
        origin = self.server.origin
        channel = self.request
        channel.settimeout(10)
        channel.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        record = {
            "connection_id": 0, "peer_ip": self.client_address[0], "request_bytes": 0,
            "request_sha256": None, "request_matches": False, "request_eof": False,
            "prefix_sent": 0, "body_bytes_sent": 0, "complete": False, "error": None,
        }
        with origin.lock:
            if origin.stopping.is_set():
                return
            record["connection_id"] = len(origin.records) + 1
            origin.records.append(record)
            origin.channels.add(channel)
        received = bytearray()
        try:
            while True:
                chunk = channel.recv(len(origin.request) + 1 - len(received))
                if not chunk:
                    with origin.lock:
                        record["request_eof"] = True
                    break
                received.extend(chunk)
                if len(received) > len(origin.request):
                    raise ValueError("request exceeds the fixture request")
            if received != origin.request:
                raise ValueError("request differs from the fixture request")
            with origin.lock:
                record.update(request_bytes=len(received), request_sha256=hashlib.sha256(received).hexdigest(),
                              request_matches=True)
            with origin.path.open("rb") as source:
                channel.sendall(source.read(origin.prefix))
                with origin.lock:
                    record.update(prefix_sent=origin.prefix, body_bytes_sent=origin.prefix)
                while not origin.gate.wait(0.05):
                    if origin.stopping.is_set():
                        return
                started = time.monotonic()
                sent = origin.prefix
                while chunk := source.read(BLOCK):
                    due = started + origin.duration * (sent + len(chunk) - origin.prefix) / (origin.size - origin.prefix)
                    if origin.stopping.wait(max(0, due - time.monotonic())):
                        return
                    channel.sendall(chunk)
                    sent += len(chunk)
                    with origin.lock:
                        record["body_bytes_sent"] = sent
            channel.shutdown(socket.SHUT_WR)
            with origin.lock:
                record["complete"] = True
        except (OSError, ValueError) as exc:
            with origin.lock:
                record["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            with origin.lock:
                record["request_bytes"] = len(received)
                record["request_sha256"] = hashlib.sha256(received).hexdigest()
                origin.channels.discard(channel)


class GatedOrigin:
    def __init__(self, directory, index, seed, size, prefix, duration, gate):
        self.index, self.size, self.prefix, self.duration = index, size, prefix, duration
        self.request = f"mist-multi-v1/{seed}/{index}\n".encode("ascii")
        self.path = Path(directory) / f"fixture-{index}.bin"
        with self.path.open("xb") as output:
            for offset in range(0, size, BLOCK):
                block_seed = f"mist-multi-payload-v1/{seed}/{index}/{offset}".encode("ascii")
                output.write(hashlib.shake_256(block_seed).digest(min(BLOCK, size - offset)))
        self.sha256 = sha256_file(self.path)
        self.gate = gate
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.records = []
        self.channels = set()

    def __enter__(self):
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FileHandler)
        self.server.origin = self
        self.port = self.server.server_address[1]
        self.worker = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                                       name=f"mist-multi-origin-{self.index}")
        try:
            self.worker.start()
        except BaseException:
            self.server.server_close()
            self.server.origin = None
            raise
        return self

    def snapshot(self):
        with self.lock:
            return {"index": self.index, "origin_port": self.port,
                    "connections": [record.copy() for record in self.records]}

    def __exit__(self, *exc):
        self.stopping.set()
        with self.lock:
            channels = tuple(self.channels)
        for channel in channels:
            try:
                channel.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.server.shutdown()
        self.worker.join()
        self.server.server_close()
        self.server.origin = None


def _configuration(request):
    if not isinstance(request, dict):
        raise ValueError("initial control message must be a JSON object")
    for name in ("certificate", "private_key", "password"):
        if not isinstance(request.get(name), str) or not request[name]:
            raise ValueError(f"missing {name}")
    count = request.get("sessions", 4)
    size = request.get("file_bytes", 1024 * 1024)
    prefix = request.get("prefix_bytes", 16384)
    seed = request.get("seed", 20261115)
    duration = request.get("duration_seconds", 2)
    ttl = request.get("ttl", 15)
    if type(count) is not int or not 1 <= count <= 32:
        raise ValueError("sessions must be in 1..32")
    if type(size) is not int or not 2 <= size <= 16 * 1024 * 1024:
        raise ValueError("file_bytes must be in 2..16777216")
    if type(prefix) is not int or not 0 < prefix < size or type(seed) is not int:
        raise ValueError("invalid prefix_bytes or seed")
    if not isinstance(duration, (int, float)) or not math.isfinite(duration) or not 0 <= duration <= 60:
        raise ValueError("duration_seconds must be finite and in 0..60")
    if not isinstance(ttl, (int, float)) or not math.isfinite(ttl) or ttl <= 0:
        raise ValueError("ttl must be positive and finite")
    return count, size, prefix, seed, duration, ttl


def run(binary):
    line = sys.stdin.readline()
    if not line:
        return
    request = json.loads(line)
    count, size, prefix, seed, duration, ttl = _configuration(request)
    host = guest_address(request.get("bind_host"))
    route = default_route()
    if "via" not in route:
        raise ValueError("split ingress requires a WSL NAT default IPv4 gateway")
    windows_peer = str(ipaddress.IPv4Address(route[route.index("via") + 1]))
    metadata = environment(binary)
    before = resources(include_child_resources=True)
    gate = threading.Event()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mist-vm-multi-")))
        (directory / "server.crt").write_text(request["certificate"], encoding="ascii")
        (directory / "server.key").write_text(request["private_key"], encoding="ascii")
        origins = [stack.enter_context(GatedOrigin(directory, index, seed, size, prefix, duration, gate))
                   for index in range(count)]
        pool = stack.enter_context(ObservedSharedExit(
            directory, ttl=ttl, max_sessions=count, max_channels=4 * count, bind_host=host,
            allowed_peers=(host, windows_peer),
        ))
        # All B streams share this one Hysteria server and one fixed destination.
        port = stack.enter_context(server_at(binary, directory, host, None, pool.port, request["password"],
                                            target_host=host))
        extra = {}
        if request.get("two_guest_carriers"):
            port_a = stack.enter_context(server_at(binary, directory, host, None, pool.port, request["password"],
                                                  target_host=host))
            extra["udp_port_a"] = port_a
        flows = []
        for origin in origins:
            token = pool.issue(origin.port)
            flows.append({"index": origin.index, "token": token.hex(),
                          "token_id": hashlib.sha256(token).hexdigest()[:16], "size": size,
                          "prefix_bytes": prefix, "sha256": origin.sha256, "request_hex": origin.request.hex()})

        def status():
            return {"pool": pool.snapshot(), "states": pool.states(),
                    "origins": [origin.snapshot() for origin in origins]}

        _emit("ready", udp_host=host, udp_port=port, target_host=host, target_port=pool.port,
              windows_peer=windows_peer, allowed_target_peers=[host, windows_peer],
              environment=metadata, flows=flows, resources_before=before,
              resources_ready=resources(include_child_resources=True), **extra)
        for line in sys.stdin:
            command = json.loads(line)
            if command == "release":
                gate.set()
                _emit("released")
            elif command == "snapshot":
                _emit("snapshot", **status(), resources=resources(include_child_resources=True))
            elif command == "stop":
                break
            else:
                raise ValueError("unknown multi-exit command")
        before_shutdown = resources(include_child_resources=True)
    _emit("stopped", pool_after=pool.snapshot(), states=pool.states(),
          origins=[origin.snapshot() for origin in origins], resources_before_shutdown=before_shutdown,
          resources_after=resources(include_child_resources=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    os.umask(0o077)
    try:
        run(parser.parse_args().binary.resolve(strict=True))
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        # Startup tool errors can contain raw transport logs, so return only the exception type.
        _emit("error", error=f"multi-exit failed ({type(exc).__name__})")
        raise SystemExit(1)
