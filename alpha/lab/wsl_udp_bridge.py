"""Transport UDP payloads over WSL stdio when Windows cannot route to the VM.

Each Windows sender gets a separate guest UDP socket. The local pipe preserves
records and can queue bytes; loss, latency and rate in the benchmark are applied
separately on the guest veth. Only one fixed guest-local destination is allowed.
"""

import argparse
import errno
import ipaddress
import json
import os
import select
import socket
import struct
import subprocess
import sys
import threading


HEADER = struct.Struct("!BH")
MAX_PAYLOAD = 65507
MAX_FLOWS = 32
READY = 255


def _frame(flow, data):
    return HEADER.pack(flow, len(data)) + data


def _read(stream, size):
    output = bytearray()
    while len(output) < size:
        piece = stream.read(size - len(output))
        if not piece:
            if output:
                raise EOFError("truncated WSL UDP frame")
            return None
        output.extend(piece)
    return bytes(output)


def _write(stream, data):
    view = memoryview(data)
    while view:
        sent = stream.write(view)
        if not sent:
            raise OSError("WSL UDP pipe closed during write")
        view = view[sent:]


def _guest(host, port):
    # select() must see actual fd readiness; use os.read, not buffered stdin.
    source = sys.stdin.fileno()
    output = sys.stdout.buffer
    channels, ids = {}, {}
    pending = bytearray()
    stats = {"to_server": 0, "from_server": 0, "send_would_block": 0, "connection_refused": 0}
    try:
        _write(output, _frame(READY, b""))
        output.flush()
        while True:
            ready, _, _ = select.select([source, *ids], [], [])
            for channel in ready:
                if channel == source:
                    part = os.read(source, 65536)
                    if not part:
                        if pending:
                            raise EOFError("truncated WSL UDP input")
                        return
                    pending.extend(part)
                    consumed = 0
                    while len(pending) - consumed >= HEADER.size:
                        flow, size = HEADER.unpack_from(pending, consumed)
                        if flow >= MAX_FLOWS or size > MAX_PAYLOAD:
                            raise ValueError("invalid WSL UDP input header")
                        start = consumed + HEADER.size
                        if len(pending) - start < size:
                            break
                        if flow not in channels:
                            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            channels[flow] = sock
                            sock.bind((host, 0))
                            sock.setblocking(False)
                            sock.connect((host, port))
                            ids[sock] = flow
                        try:
                            sent = channels[flow].send(pending[start:start + size])
                            if sent != size:
                                raise OSError("partial UDP send")
                            stats["to_server"] += 1
                        except BlockingIOError:
                            stats["send_would_block"] += 1
                        except ConnectionRefusedError:
                            stats["connection_refused"] += 1
                        consumed = start + size
                    del pending[:consumed]
                else:
                    try:
                        data = channel.recv(MAX_PAYLOAD)
                    except BlockingIOError:
                        continue
                    except ConnectionRefusedError:
                        stats["connection_refused"] += 1
                        continue
                    _write(output, _frame(ids[channel], data))
                    output.flush()
                    stats["from_server"] += 1
    finally:
        for sock in channels.values():
            sock.close()
        print(json.dumps(stats), file=sys.stderr, flush=True)


class GuestUDPBridge:
    def __init__(self, distro, guest_dir, guest_host, target_port):
        self.source_host = str(ipaddress.IPv4Address(guest_host))
        if type(target_port) is not int or not 0 < target_port <= 65535:
            raise ValueError("invalid WSL UDP target port")
        self._command = ["wsl.exe", "-d", str(distro), "--cd", str(guest_dir), "--exec",
                         "python3", "-B", "-u", "-m", "lab.wsl_udp_bridge", "--peer",
                         self.source_host, str(target_port)]
        self.address = self.port = None
        self._front = self._child = self._reader = self._writer = None
        self._ready = threading.Event()
        self._stopping = threading.Event()
        self._errors = []
        self._ids, self._clients = {}, {}
        self._count = {"to_server": 0, "from_server": 0, "flow_limit": 0}
        self._guest_stats = None

    def __enter__(self):
        try:
            self._front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._front.bind(("127.0.0.1", 0))
            self._front.settimeout(.1)
            self.address = self._front.getsockname()
            self.port = self.address[1]
            self._child = subprocess.Popen(self._command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, bufsize=0,
                                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self._reader = threading.Thread(target=self._receive, name="mist-wsl-udp-receive")
            self._reader.start()
            if not self._ready.wait(10) or self._errors:
                raise RuntimeError(f"WSL UDP bridge startup failed: {self._errors}")
            self._writer = threading.Thread(target=self._send, name="mist-wsl-udp-send")
            self._writer.start()
            return self
        except BaseException:
            self.close()
            raise

    def _receive(self):
        try:
            output = self._child.stdout
            if _read(output, HEADER.size) != _frame(READY, b""):
                raise RuntimeError("missing WSL UDP ready header")
            self._ready.set()
            while True:
                header = _read(output, HEADER.size)
                if header is None and self._stopping.is_set():
                    return
                if header is None:
                    raise EOFError("unexpected EOF from WSL UDP peer")
                flow, size = HEADER.unpack(header)
                if flow not in self._clients or size > MAX_PAYLOAD:
                    raise ValueError("invalid WSL UDP output header")
                data = _read(output, size)
                if data is None:
                    raise EOFError("truncated WSL UDP output payload")
                if self._front.sendto(data, self._clients[flow]) != len(data):
                    raise OSError("partial loopback UDP send")
                self._count["from_server"] += 1
        except Exception as exc:
            self._errors.append(f"receive: {exc}")
            self._ready.set()

    def _send(self):
        try:
            while not self._stopping.is_set():
                try:
                    data, client = self._front.recvfrom(MAX_PAYLOAD)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    # A Windows application closed its UDP socket during teardown.
                    continue
                if client not in self._ids:
                    if len(self._ids) == MAX_FLOWS:
                        self._count["flow_limit"] += 1
                        continue
                    flow = len(self._ids)
                    self._ids[client] = flow
                    self._clients[flow] = client
                _write(self._child.stdin, _frame(self._ids[client], data))
                self._count["to_server"] += 1
        except Exception as exc:
            self._errors.append(f"send: {exc}")

    def snapshot(self):
        return {"backend": "wsl-stdio-udp", "address": self.address, "source_host": self.source_host,
                "flows": len(self._ids), "counters": self._count.copy(), "errors": self._errors.copy(),
                "guest_after_stop": self._guest_stats}

    def close(self):
        if self._stopping.is_set():
            return
        self._stopping.set()
        child = self._child
        try:
            if child is not None:
                if self._writer is not None:
                    self._writer.join(2)
                    if self._writer.is_alive():
                        child.kill()
                        self._writer.join(2)
                child.stdin.close()
                try:
                    child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=4)
                if self._reader is not None:
                    self._reader.join(2)
                detail = child.stderr.read(16384).decode("utf-8", errors="replace").strip()
                if child.returncode != 0:
                    self._errors.append(f"guest status {child.returncode}: {detail[-1500:]}")
                elif detail:
                    self._guest_stats = json.loads(detail)
                if any(thread and thread.is_alive() for thread in (self._reader, self._writer)):
                    self._errors.append("bridge worker failed to stop")
        finally:
            if child is not None:
                for stream in (child.stdin, child.stdout, child.stderr):
                    stream.close()
            if self._front is not None:
                self._front.close()
        if self._errors:
            raise RuntimeError(f"WSL UDP bridge: {self._errors}")

    def __exit__(self, exc_type, exc, traceback):
        self.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", nargs=2, required=True, metavar=("GUEST_IP", "DEST_PORT"))
    options = parser.parse_args()
    _guest(str(ipaddress.IPv4Address(options.peer[0])), int(options.peer[1]))
