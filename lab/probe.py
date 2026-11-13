"""Application endpoints for testing TCP session continuity."""

import hashlib
import socket
import socketserver
import struct
import threading
import time


_NUMBER = struct.Struct("!Q")
_FRAME_SIZE = 1024


def _frame(seq):
    header = _NUMBER.pack(seq)
    return header + hashlib.shake_256(header).digest(_FRAME_SIZE - len(header))


def _read_exact(sock, size, deadline=None, stopping=None):
    """Read one fixed-size record, including across fragmented socket reads."""
    data = bytearray(size)
    remaining = memoryview(data)
    while remaining:
        if deadline is not None:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise TimeoutError("application reply deadline exceeded")
            sock.settimeout(timeout)
        try:
            received = sock.recv_into(remaining)
        except TimeoutError:
            if stopping is not None and not stopping.is_set():
                continue
            raise
        if not received:
            raise ConnectionError("peer closed the application stream")
        remaining = remaining[received:]
    return bytes(data)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        try:
            while not server.stopping.is_set():
                frame = _read_exact(self.request, _FRAME_SIZE, stopping=server.stopping)
                seq = _NUMBER.unpack_from(frame)[0]
                valid_frame = frame == _frame(seq)
                connection_id = server.record(self.request, seq, valid_frame)
                if not valid_frame:
                    return
                self.request.sendall(_NUMBER.pack(connection_id) + frame)
        except OSError:
            # A path failure or a closed client is an expected trial outcome.
            return


class _Server(socketserver.ThreadingTCPServer):
    def __init__(self, bind_host, allowed_peers):
        self.allowed_peers = allowed_peers
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.active = {}
        self.records = []
        super().__init__((bind_host, 0), _Handler)

    def get_request(self):
        sock, address = super().get_request()
        if self.allowed_peers is not None and address[0] not in self.allowed_peers:
            sock.close()
            raise ConnectionAbortedError("origin peer outside the benchmark")
        sock.settimeout(0.25)
        with self.lock:
            record = {
                "connection_id": len(self.records) + 1,
                "peer_ip": address[0],
                "count": 0,
                "first_seq": None,
                "last_seq": None,
                "contiguous": True,
            }
            self.records.append(record)
            self.active[sock] = record
        return sock, address

    def record(self, sock, seq, valid_frame):
        with self.lock:
            record = self.active[sock]
            if record["count"] == 0:
                record["first_seq"] = seq
            elif seq != record["last_seq"] + 1:
                record["contiguous"] = False
            if not valid_frame:
                record["contiguous"] = False
            record["last_seq"] = seq
            record["count"] += 1
            return record["connection_id"]

    def close_request(self, sock):
        with self.lock:
            self.active.pop(sock, None)
        super().close_request(sock)


class Origin:
    """A TCP origin with one independent sequence and ID per accepted socket."""

    def __init__(self, *, bind_host="127.0.0.1", allowed_peers=None):
        if bind_host != "127.0.0.1" and not allowed_peers:
            raise ValueError("an external origin bind requires explicit benchmark peers")
        self._bind_host = bind_host
        self._allowed_peers = None if allowed_peers is None else frozenset(allowed_peers)

    def __enter__(self):
        self._server = _Server(self._bind_host, self._allowed_peers)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="mist-origin",
        )
        self._thread.start()
        return self

    def snapshot(self):
        with self._server.lock:
            return [record.copy() for record in self._server.records]

    def __exit__(self, *exc):
        self._server.stopping.set()
        self._server.shutdown()
        self._thread.join()
        # ThreadingTCPServer joins its non-daemon request threads here.
        self._server.server_close()


class Probe:
    """Single TCP connection, no application-level reconnect or retransmit."""

    def __init__(self, port, timeout=2.0):
        self.port = port
        self.timeout = timeout
        self._sock = None
        self._next_seq = None
        self._connection_id = None

    def __enter__(self):
        if self._sock is not None:
            raise RuntimeError("create a new Probe for each connection")
        self._sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        return self

    def exchange(self, seq):
        if self._next_seq is not None and seq != self._next_seq:
            raise ValueError(f"expected sequence {self._next_seq}, got {seq}")
        frame = _frame(seq)
        deadline = time.monotonic() + self.timeout
        try:
            self._sock.settimeout(self.timeout)
            self._sock.sendall(frame)
            reply = _read_exact(self._sock, _NUMBER.size + _FRAME_SIZE, deadline)
            connection_id = _NUMBER.unpack_from(reply)[0]
            if reply[_NUMBER.size:] != frame:
                raise ConnectionError(f"incorrect application echo for sequence {seq}")
            if not connection_id or self._connection_id not in (None, connection_id):
                raise ConnectionError("origin connection identity changed")
        except OSError:
            self._sock.close()
            raise
        self._connection_id = connection_id
        self._next_seq = seq + 1
        return connection_id

    def __exit__(self, *exc):
        self._sock.close()
