"""Run two independent Hysteria 2 paths to one loopback TCP service."""

import json
import math
import os
import random
import secrets
import select
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections import deque
from contextlib import ExitStack, contextmanager
from pathlib import Path


HOST = "127.0.0.1"
LINK_PROFILES = {
    "lan": {"one_way_delay_ms": 0, "uniform_jitter_plus_minus_ms": 0, "drop_probability": 0},
    "regional": {"one_way_delay_ms": 15, "uniform_jitter_plus_minus_ms": 4, "drop_probability": 0},
    "variable": {"one_way_delay_ms": 32, "uniform_jitter_plus_minus_ms": 12, "drop_probability": 0.0075},
}


class _LinkSampler:
    """One seeded loss and delay stream per relay direction."""

    def __init__(self, profile, stream_seed):
        settings = LINK_PROFILES[profile]
        self.base_ms = settings["one_way_delay_ms"]
        self.jitter_ms = settings["uniform_jitter_plus_minus_ms"]
        self.drop_probability = settings["drop_probability"]
        self.stream_seed = stream_seed
        self.rng = random.Random(stream_seed)
        self.sampled = 0
        self.dropped = 0
        self.delayed = 0
        self.forwarded = 0

    def sample(self):
        self.sampled += 1
        if self.drop_probability and self.rng.random() < self.drop_probability:
            self.dropped += 1
            return None
        if not self.base_ms:
            return 0.0
        self.delayed += 1
        return (self.base_ms + self.rng.uniform(-self.jitter_ms, self.jitter_ms)) / 1000

    def snapshot(self):
        return {"stream_seed": self.stream_seed, "sampled_datagrams": self.sampled,
                "delayed_datagrams": self.delayed, "dropped_datagrams": self.dropped,
                "forwarded_datagrams": self.forwarded}


def _unused_port(kind, host=HOST):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


class _DelayQueue:
    """Datagrams in one direction, ordered by arrival and scheduled with monotonic time."""

    def __init__(self):
        self.delay = 0.0
        self.until = 0.0
        self.packets = deque()
        self.delayed_by_policy = 0
        self.enqueued = 0
        self.released = 0
        self.discarded_on_cut = 0
        self.wall_hold = False
        self.hold_timing = None

    def pause(self, started, seconds):
        self.until = started + seconds
        self.wall_hold = True
        self.hold_timing = {"started": started, "programmed_ms": seconds * 1000,
                            "first_arrival_ms": None, "first_release_ms": None, "last_release_ms": None,
                            "held": len(self.packets), "released": 0}
        # A pause also fences datagrams already awaiting delivery under an earlier delay.
        if self.packets:
            self.hold_timing["first_arrival_ms"] = 0.0
            self.packets = deque((max(due, self.until), data, address, leg, self.hold_timing)
                                 for due, data, address, leg, _ in self.packets)

    def hold(self, data, address, leg, link_delay=0.0):
        now = time.monotonic()
        affected = now < self.until and (self.wall_hold or self.delay > 0)
        if not affected and not self.packets and not link_delay:
            return False
        timing = None
        due = now + link_delay
        if affected:
            self.delayed_by_policy += 1
            if self.wall_hold:
                due = max(due, self.until)
                timing = self.hold_timing
                timing["held"] += 1
                if timing["first_arrival_ms"] is None:
                    timing["first_arrival_ms"] = 1000 * (now - timing["started"])
            else:
                due += self.delay
        if self.packets:
            due = max(due, self.packets[-1][0])
        self.packets.append((due, data, address, leg, timing))
        self.enqueued += 1
        return True

    def cut(self):
        self.discarded_on_cut += len(self.packets)
        self.packets.clear()
        self.until = 0.0

    def snapshot(self):
        state = {"pending": len(self.packets), "delayed_by_policy": self.delayed_by_policy,
                 "enqueued": self.enqueued, "released": self.released, "discarded_on_cut": self.discarded_on_cut}
        if self.hold_timing is not None:
            state["hold"] = {k: v for k, v in self.hold_timing.items() if k != "started"}
        return state


class _Route:
    """The client's address for this relay never changes; its server-side NAT can change."""

    def __init__(self, server_address, front, legs):
        self.server = server_address
        self.front = front
        self.legs = legs
        self.active = legs[0]
        self.gate = threading.Lock()
        self.stop = threading.Event()
        self.queues = {direction: _DelayQueue() for direction in ("to_exit", "from_exit")}
        self.link = {}
        self.counts = {
            sock: {"source_port": sock.getsockname()[1], "to_exit": 0, "from_exit": 0,
                   "bytes_to_exit": 0, "bytes_from_exit": 0}
            for sock in legs
        }

    def __call__(self):
        with self.gate:
            for queue in self.queues.values():
                queue.cut()
            self.active = self.legs[1] if len(self.legs) == 2 else None
            return {
                "before_port": self.legs[0].getsockname()[1],
                "after_port": self.active.getsockname()[1] if self.active else None,
            }

    def set_link_profile(self, profile, seed, path):
        """Start impairment on an established Hysteria path, before the first app socket."""
        with self.gate:
            self.link = {direction: _LinkSampler(profile, f"{seed}/{path}/{direction}")
                         for direction in self.queues}

    def link_snapshot(self):
        with self.gate:
            return {direction: sampler.snapshot() for direction, sampler in self.link.items()}

    def delay(self, seconds, *, duration=None, direction="from_exit"):
        """Delay arrivals in the selected direction for an optional window. Zero ends the injection.

        'to_exit' delays requests, 'from_exit' delays replies, and 'both' delays each direction.
        Queued datagrams retain their due times. Later arrivals stay in FIFO order in each direction.
        A hard cut discards any pending datagrams belonging to the old path.
        """
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError("delay must be finite and non-negative")
        if duration is not None and (not math.isfinite(duration) or duration <= 0):
            raise ValueError("delay duration must be finite and positive")
        if direction not in (*self.queues, "both"):
            raise ValueError("direction must be to_exit, from_exit or both")
        with self.gate:
            until = math.inf if duration is None else time.monotonic() + duration
            for name, queue in self.queues.items():
                if name == direction or direction == "both":
                    queue.delay = seconds
                    queue.until = until
                    queue.wall_hold = False
        return {"direction": direction, "delay_seconds": seconds, "duration_seconds": duration}

    def pause(self, seconds, *, direction="both"):
        """Hold traffic until one shared wall-clock deadline, then drain each direction in arrival order."""
        if not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("pause duration must be finite and positive")
        if direction not in (*self.queues, "both"):
            raise ValueError("direction must be to_exit, from_exit or both")
        with self.gate:
            started = time.monotonic()
            for name, queue in self.queues.items():
                if name == direction or direction == "both":
                    queue.pause(started, seconds)
        return {"direction": direction, "mode": "wall_clock_hold", "duration_seconds": seconds}

    def snapshot(self):
        with self.gate:
            return {
                "active_port": self.active.getsockname()[1] if self.active else None,
                "legs": [dict(self.counts[sock]) for sock in self.legs],
                "request_queue": self.queues["to_exit"].snapshot(),
                "reply_queue": self.queues["from_exit"].snapshot(),
            }

    def _send(self, direction, data, address, leg):
        sender = leg if direction == "to_exit" else self.front
        sender.sendto(data, address)
        self.counts[leg][direction] += 1
        self.counts[leg]["bytes_" + direction] += len(data)
        if self.link:
            self.link[direction].forwarded += 1

    def _send_or_queue(self, direction, data, address, leg):
        delay = self.link[direction].sample() if self.link else 0.0
        if delay is not None and not self.queues[direction].hold(data, address, leg, delay):
            self._send(direction, data, address, leg)

    def _release_due(self):
        wait = 0.05
        with self.gate:
            for direction, queue in self.queues.items():
                while queue.packets:
                    due, data, address, leg, timing = queue.packets[0]
                    remaining = due - time.monotonic()
                    if remaining > 0:
                        wait = min(wait, remaining)
                        break
                    self._send(direction, data, address, leg)
                    if timing is not None:
                        elapsed = 1000 * (time.monotonic() - timing["started"])
                        if timing["first_release_ms"] is None:
                            timing["first_release_ms"] = elapsed
                        timing["last_release_ms"] = elapsed
                        timing["released"] += 1
                    queue.packets.popleft()
                    queue.released += 1
        return wait

    def forward(self):
        client = None
        sockets = [self.front, *self.legs]
        while not self.stop.is_set():
            readable, _, _ = select.select(sockets, [], [], self._release_due())
            for sock in readable:
                try:
                    data, peer = sock.recvfrom(65535)
                except ConnectionResetError:
                    # Windows reports an ICMP port-unreachable when a peer exits.
                    continue
                with self.gate:
                    leg = self.active
                    if leg is None:
                        continue
                    if sock is self.front and peer[0] == HOST:
                        client = peer
                        self._send_or_queue("to_exit", data, self.server, leg)
                    elif sock is leg and peer == self.server and client is not None:
                        self._send_or_queue("from_exit", data, client, leg)


@contextmanager
def _relay(server_address, switch_route=False):
    # Ask the OS which local interface reaches this exit. UDP connect sends no packets.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as selector:
        selector.connect(server_address)
        egress_host = selector.getsockname()[0]
    with ExitStack() as stack:
        sockets = []
        for host in [HOST, egress_host] + ([egress_host] if switch_route else []):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((host, 0))
            sockets.append(sock)
        front, *legs = sockets
        route = _Route(server_address, front, legs)
        worker = threading.Thread(target=route.forward, name="hy2-udp-relay")
        worker.start()
        try:
            yield front.getsockname()[1], route
        finally:
            route.stop.set()
            worker.join()


def _stop(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _launch(stack, binary, folder, name, mode, config, ready):
    config_path = folder / f"{name}.yaml"
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    log_path = folder / f"{name}.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [binary, mode, "-c", str(config_path)],
            cwd=folder,
            env={**os.environ, "HYSTERIA_DISABLE_UPDATE_CHECK": "1", "HYSTERIA_LOG_LEVEL": "info"},
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    stack.callback(_stop, process)
    deadline = time.monotonic() + 12
    while True:
        messages = log_path.read_text(encoding="utf-8", errors="replace")
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited with {process.returncode}: {messages[-4000:]}")
        if ready in messages:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{name} startup timed out: {messages[-4000:]}")
        time.sleep(0.03)


@contextmanager
def server_at(binary, tempdir, bind_host, port, target_port, password, *, target_host=HOST):
    """Expose only a Hysteria path to the fixed test service."""
    base = Path(tempdir).resolve()
    if port is None:
        port = _unused_port(socket.SOCK_DGRAM, bind_host)
    with tempfile.TemporaryDirectory(prefix="hy2-exit-", dir=base) as tmp, ExitStack() as stack:
        _launch(stack, binary, Path(tmp), "server", "server", {
            "listen": f"{bind_host}:{port}",
            "auth": {"type": "password", "password": password},
            "tls": {"cert": str(base / "server.crt"), "key": str(base / "server.key")},
            "acl": {"inline": [f"direct({target_host}, tcp/{target_port})", "reject(all)"]},
        }, "server up and running")
        yield port


@contextmanager
def client_paths(binary, tempdir, server_address, target_port, password, *, switch_route=False,
                 standby_address=None, target_host=HOST, startup_retries=None):
    base = Path(tempdir).resolve()
    with tempfile.TemporaryDirectory(prefix="hy2-clients-", dir=base) as tmp, ExitStack() as stack:
        paths = []
        for name, address in (("client-a", server_address), ("client-b", standby_address or server_address)):
            relay_port, cut = stack.enter_context(
                _relay(address, switch_route=switch_route and name == "client-a")
            )
            local_port = _unused_port(socket.SOCK_STREAM)
            config = {
                "server": f"{HOST}:{relay_port}",
                "auth": password,
                "tls": {"sni": "localhost", "ca": str(base / "server.crt")},
                "tcpForwarding": [{
                    "listen": f"{HOST}:{local_port}",
                    "remote": f"{target_host}:{target_port}",
                }],
            }
            try:
                _launch(stack, binary, Path(tmp), name, "client", config, "TCP forwarding listening")
            except RuntimeError as exc:
                if startup_retries is None or "timeout: no recent network activity" not in str(exc):
                    raise
                # A cold VM can be reachable after the first QUIC handshake expires.
                # Only retry before opening the application socket and record the first failure.
                startup_retries.append({"client": name, "reason": "QUIC handshake timeout", "route": cut.snapshot()})
                _launch(stack, binary, Path(tmp), name, "client", config, "TCP forwarding listening")
            paths.append((local_port, cut))
        yield paths


@contextmanager
def hy2_paths(binary, tempdir, target_port, *, switch_route=False):
    """Yield (TCP port A, TCP port B, cut_A) for a local Hysteria 2 benchmark.

    tempdir must contain server.crt (trusted by the clients for localhost) and
    server.key. Both clients establish their QUIC sessions before this yields.
    cut_A() drops A's UDP in both directions. With switch_route=True, it moves
    A to a different source port at the same exit. cut_A.snapshot() reports
    counts of forwarded datagrams for each A leg.
    """
    if not isinstance(target_port, int) or not 1 <= target_port <= 65535:
        raise ValueError("target_port must be a valid TCP port")
    binary_path = shutil.which(str(binary))
    if not binary_path:
        raise FileNotFoundError(f"Hysteria 2 executable not found: {binary}")
    binary_path = str(Path(binary_path).resolve())
    base = Path(tempdir).resolve()
    cert, key = base / "server.crt", base / "server.key"
    for path in (cert, key):
        if not path.is_file():
            raise FileNotFoundError(path)
    password = secrets.token_urlsafe(32)
    server_port = _unused_port(socket.SOCK_DGRAM)
    with server_at(binary_path, base, HOST, server_port, target_port, password), client_paths(
        binary_path, base, (HOST, server_port), target_port, password, switch_route=switch_route
    ) as paths:
        yield paths[0][0], paths[1][0], paths[0][1]
