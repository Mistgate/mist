"""A deterministic file and one HTTP/1.1 download over an existing TCP session."""

import hashlib
from pathlib import Path
import socket
import socketserver
import threading
import time

from .session_exit import SessionExit


DEFAULT_SIZE = 4 * 1024 * 1024
BLOCK = 32 * 1024
REQUEST = b"GET /fixture.bin HTTP/1.1\r\nHost: benchmark.invalid\r\nConnection: close\r\n\r\n"
STATUS = b"HTTP/1.1 200 OK\r\n"


def sha256_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _headers(size):
    return STATUS + f"Content-Length: {size}\r\nConnection: close\r\n\r\n".encode("ascii")


class _FileHandler(socketserver.StreamRequestHandler):
    def handle(self):
        server = self.server
        self.request.settimeout(8)
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 64 * 1024)
        with server.lock:
            record = {"connection_id": len(server.records) + 1, "peer_ip": self.client_address[0],
                      "requests": 0, "body_bytes_sent": 0, "complete": False}
            server.records.append(record)
        try:
            if self.rfile.read(len(REQUEST)) != REQUEST:
                return
            with server.lock:
                record["requests"] += 1
            self.request.sendall(_headers(server.size))
            with server.path.open("rb") as source:
                while chunk := source.read(BLOCK):
                    self.request.sendall(chunk)
                    with server.lock:
                        record["body_bytes_sent"] += len(chunk)
            with server.lock:
                record["complete"] = True
        except OSError as exc:
            with server.lock:
                record["error"] = type(exc).__name__


class FileOrigin:
    def __init__(self, directory, size):
        if not isinstance(size, int) or not 0 < size <= 64 * 1024 * 1024:
            raise ValueError("fixture size must be 1 byte to 64 MiB")
        self.path = Path(directory) / "fixture.bin"
        self.size = size

    def __enter__(self):
        with self.path.open("xb") as dest:
            for offset in range(0, self.size, BLOCK):
                seed = b"mist-download-v1/" + offset.to_bytes(8, "big")
                dest.write(hashlib.shake_256(seed).digest(min(BLOCK, self.size - offset)))
        self.sha256 = sha256_file(self.path)
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FileHandler)
        self.server.path = self.path
        self.server.size = self.size
        self.server.lock = threading.Lock()
        self.server.records = []
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                                       name="mist-file-origin")
        self.thread.start()
        return self

    def snapshot(self):
        with self.server.lock:
            return [record.copy() for record in self.server.records]

    def __exit__(self, *exc):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()


class DownloadExit(SessionExit):
    """Test instrumentation at the boundary between session commit and K delivery."""

    def __init__(self, *args, drop_first_resume_reply=False, **kwargs):
        super().__init__(*args, **kwargs)
        self._drop_first = drop_first_resume_reply
        self._resume_replies = []

    def _send_attach_reply(self, channel, epoch):
        if epoch != 2:
            return super()._send_attach_reply(channel, epoch)
        event = {"epoch": epoch, "source": channel.getpeername()[0], "committed_epoch": self._epoch,
                 "down_acked": self._down, "up_accepted": self._up}
        if self._drop_first and not self._resume_replies:
            self._resume_replies.append({**event, "action": "suppressed"})
            return False
        sent = super()._send_attach_reply(channel, epoch)
        self._resume_replies.append({**event, "action": "sent"})
        return sent

    def snapshot(self):
        result = super().snapshot()
        with self.lock:
            result["resume_replies"] = [event.copy() for event in self._resume_replies]
        return result


def download(port, path, size, threshold, timeout, at_threshold):
    """One socket, one HTTP request, one file. Hash exactly what reached the destination disk."""
    if not 0 < threshold < size:
        raise ValueError("cut threshold must lie inside the file")
    result = {"bytes_received": 0, "app_connections": 0, "requests": 0, "eof": False,
              "bytes_at_event": None, "first_byte_after_event_ms": None,
              "largest_read_gap_after_event_ms": None, "bytes_before_largest_gap": None, "error": None}
    started = time.monotonic()
    event_time = None
    last_progress = None
    try:
        with path.open("xb") as dest, socket.create_connection(("127.0.0.1", port), timeout) as app:
            result["app_connections"] += 1
            app.sendall(REQUEST)
            result["requests"] += 1
            with app.makefile("rb") as reader:
                header = _headers(size)
                if reader.read(len(header)) != header:
                    raise ValueError("invalid HTTP status, content length or headers")
                result["header_bytes"] = len(header)
                while result["bytes_received"] < size:
                    remaining = (size if event_time is not None else threshold) - result["bytes_received"]
                    # read1 avoids waiting for a full block before recording progress after a cut.
                    chunk = reader.read1(min(BLOCK, remaining))
                    if not chunk:
                        raise EOFError("EOF before Content-Length")
                    if event_time is not None:
                        now = time.monotonic()
                        if result["first_byte_after_event_ms"] is None:
                            result["first_byte_after_event_ms"] = round((now - event_time) * 1000, 3)
                        gap_ms = round((now - last_progress) * 1000, 3)
                        if result["largest_read_gap_after_event_ms"] is None or gap_ms > result["largest_read_gap_after_event_ms"]:
                            result["largest_read_gap_after_event_ms"] = gap_ms
                            result["bytes_before_largest_gap"] = result["bytes_received"]
                        last_progress = now
                    dest.write(chunk)
                    result["bytes_received"] += len(chunk)
                    if event_time is None and result["bytes_received"] == threshold:
                        dest.flush()
                        result["bytes_at_event"] = threshold
                        event_time = time.monotonic()
                        last_progress = event_time
                        result["route_change"] = at_threshold()
                if reader.read(1):
                    raise ValueError("trailing bytes after advertised file length")
                result["eof"] = True
    except (OSError, EOFError, ValueError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    result["sha256"] = sha256_file(path) if path.exists() else None
    return result
