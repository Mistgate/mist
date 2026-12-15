"""Repeatable TLS loopback download/control pairs with symmetric delay and optional loss of A."""

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import select
import socket
import socketserver
import tempfile
import threading
from time import perf_counter as clock

from lab.certs import make_cert
from lab.download import FileOrigin, REQUEST, _headers
from lab.session_client import SessionClient
from lab.shared_exit import SharedExit


HOST = "127.0.0.1"
SIZE = 512 * 1024
MARGIN = 64 * 1024


@contextmanager
def route(port, rtt_ms, cut, pause_ms=0):
    """Both directions keep reading while earlier bytes wait. Drop queued bytes at the cut."""
    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection((HOST, port), 5) as back:
                peers = {self.request: back, back: self.request}
                for s in peers:
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    s.settimeout(4)
                pending = deque()
                while not stop.is_set():
                    try:
                        while pending and pending[0][0] <= clock():
                            if pause_ms and cut.is_set():
                                # Hold A's next queued bytes once, in order,
                                # without losing a record or closing a socket.
                                stop.wait(pause_ms / 1000)
                                cut.clear()
                            _, dest, block = pending.popleft()
                            if not block:
                                return
                            if not cut.is_set():
                                dest.sendall(block)
                        if len(pending) >= 512:
                            raise RuntimeError("delay queue exhausted")
                        wait = max(0, pending[0][0] - clock()) if pending else 0.1
                        for src in select.select(list(peers), [], [], wait)[0]:
                            data = src.recv(65536)
                            pending.append((clock() + rtt_ms / 2000, peers[src], data))
                            if not data:
                                # Deliver any final TLS records queued before EOF in order.
                                peers.pop(src)
                                if not peers:
                                    return
                    except OSError:
                        return

    stop = threading.Event()
    with socketserver.ThreadingTCPServer((HOST, 0), Relay) as proxy:
        worker = threading.Thread(target=proxy.serve_forever, args=(.03,))
        worker.start()
        try:
            yield proxy.server_address[1]
        finally:
            stop.set()
            proxy.shutdown()
            worker.join()


def trial(root, rtt, failover, number, pause_ms=0):
    row = dict(trial=number, added_rtt_ms=rtt, cut=failover, bytes=0, sha_ok=False)
    if pause_ms:
        row["pause_ms"] = pause_ms
    cut = threading.Event()
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        origin = stack.enter_context(FileOrigin(folder, SIZE))
        server = stack.enter_context(SharedExit(root))
        paths = (stack.enter_context(route(server.port, rtt, cut, pause_ms)),
                 stack.enter_context(route(server.port, rtt, threading.Event())))
        token = server.issue(origin.port)
        client = stack.enter_context(SessionClient(paths, root, token))
        body = bytearray()
        start = clock()
        try:
            with socket.create_connection((HOST, client.port), 6) as app:
                app.sendall(REQUEST)
                with app.makefile("rb") as f:
                    header = _headers(SIZE)
                    if f.read(len(header)) != header:
                        raise EOFError("response header incomplete")
                    for end in (MARGIN, SIZE // 2, SIZE // 2 + 16384, SIZE - MARGIN, SIZE):
                        body.extend(f.read(end - len(body)))
                        if len(body) != end:
                            raise EOFError("short body")
                        if end == MARGIN:
                            first = clock()
                        elif end == SIZE // 2 and (failover or pause_ms):
                            cut.set()
                            since = clock()
                        elif end == SIZE // 2 + 16384 and (failover or pause_ms):
                            key = "next_16k_after_pause_ms" if pause_ms else "next_16k_after_cut_ms"
                            row[key] = round((clock() - since) * 1000, 3)
                        elif end == SIZE - MARGIN:
                            last = clock()
                    row["full_body_ms"] = round((clock() - start) * 1000, 2)
                    if not (failover or pause_ms):
                        row["steady_mbps"] = round((SIZE - 2 * MARGIN) * 8 / (last - first) / 1e6, 4)
                    row["eof"] = not f.read(1)
                    row["sha256"] = hashlib.sha256(body).hexdigest()
                    row["sha_ok"] = row["sha256"] == origin.sha256
        except (OSError, EOFError) as err:
            row["error"] = type(err).__name__
        row["bytes"] = len(body)
        status = client.snapshot()
        for key in ("epoch", "rtt_samples", "failover_attempts", "resume_attempts", "bulk_download"):
            row[key] = status[key]
        row["connections"] = len(origin.snapshot())
        row["requests"] = sum(x["requests"] for x in origin.snapshot())
        row["ok"] = (row["sha_ok"] and row["eof"] and row["connections"] == row["requests"] == 1
                     and row["epoch"] == 1 + int(failover) and row["failover_attempts"] == int(failover))
        if not row["ok"]:
            row["client_error"] = status["error"]
            row["events"] = status["events"]
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=3, choices=range(1, 21))
    parser.add_argument("--pause-ms", type=int, default=0, choices=(0, 50, 100),
                        help="replace controls by temporary stalls on A, keep permanent cut cases")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        make_cert(root)
        with args.output.open("x", encoding="utf-8") as out, ThreadPoolExecutor(8) as pool:
            cases = [(delay, cut) for delay in (50, 100, 200, 300) for cut in (False, True)]
            passed = 0
            for number in range(1, args.rounds + 1):
                tasks = [pool.submit(trial, root, delay, cut, number, 0 if cut else args.pause_ms)
                         for delay, cut in cases]
                for task in tasks:
                    row = task.result()
                    print(json.dumps(row), file=out, flush=True)
                    passed += int(row["ok"])
                cases.reverse()
            print(f"{passed}/{len(cases) * args.rounds} transfers passed")
            return int(passed != len(cases) * args.rounds)


if __name__ == "__main__":
    raise SystemExit(main())
