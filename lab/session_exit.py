"""Session exit. One provisioned token owns at most one loopback origin socket."""

import hmac
import math
import select
import socket
import socketserver
import ssl
import threading
import time
from pathlib import Path

from .session_wire import CONTROL_ALPN, FrameError, MAX_DATA, RESUME_ALPN, recv_msg, send_msg


HOST = "127.0.0.1"
MAX_CHANNELS = 4
MAX_ATTACHMENTS = 2


class _Handler(socketserver.BaseRequestHandler):
    def standby(self, session, channel, hello):
        """Read-only until an explicit authenticated transfer arrives on this channel."""
        with session.lock:
            session.open_control(channel, hello)
        epoch = hello[1]
        send_msg(channel, "J", epoch, 0, 0)
        while not session.stopping.is_set():
            if not channel.pending() and not select.select([channel], [], [], min(session.ttl, 30))[0]:
                # A healthy owner can be transferring data for minutes without querying B.
                # Only owner activity renews the shared TTL. Expiry and migration retire B.
                with session.lock:
                    session.expire()
                    if session._control is not channel:
                        raise FrameError("standby session ended")
                continue
            frame = recv_msg(channel)
            if frame[0] == "T":
                return frame
            with session.lock:
                if frame[0] != "Q" or frame[1] != epoch or session._control is not channel:
                    raise FrameError("invalid standby operation")
                status = session.path_status(frame)
                session._standby_queries += 1
            send_msg(channel, *status)
        raise ConnectionAbortedError("standby server stopped")

    def handle(self):
        channel = self.request
        session = self.server.session
        try:
            channel.do_handshake()
            frame = recv_msg(channel)
            if channel.selected_alpn_protocol() == CONTROL_ALPN:
                frame = self.standby(session, channel, frame)
            elif frame[0] == "Q":
                # A status query never attaches this channel or extends the session TTL.
                with session.lock:
                    status = session.path_status(frame)
                send_msg(channel, *status)
                return
            with session.lock:
                session.attach(channel, frame, self.client_address[0])
                confirmed = session._send_attach_reply(channel, session._epoch)
                notifications = session._notifications and confirmed
                origin = session._origin
                notified = notifications and bool(session._pending)
                if notified:
                    send_msg(channel, "N", session._epoch, 0, 0)
            while not session.stopping.is_set():
                # SSL may already have decrypted bytes beyond the last frame.
                if notifications and not channel.pending():
                    readers = [channel, session.wake_reader]
                    if not notified:
                        readers.append(origin)
                    ready, _, _ = select.select(readers, [], [], 0.25)
                    with session.lock:
                        if channel is not session._owner:
                            return
                        if session.wake_reader in ready:
                            session.wake_reader.recv(4096)
                            if session._reverse_pending:
                                send_msg(channel, "V", session._epoch, session._reverse_marker, 0)
                                session._reverse_pending = False
                        if channel not in ready:
                            if origin in ready:
                                send_msg(channel, "N", session._epoch, 0, 0)
                                notified = True
                            continue
                frame = recv_msg(channel)
                with session.lock:
                    if frame[0] == "P":
                        session.mark_path(channel, frame)
                        continue
                    if not session.exchange(channel, frame):
                        return
                    # A data-bearing D has already told the client about this chunk.
                    notified = bool(session._pending)
        except (OSError, ValueError):
            # Losing a transport retains the origin and any unacknowledged data.
            return
        finally:
            with session.lock:
                if session._control is channel:
                    session._control = None


class _Listener(socketserver.ThreadingTCPServer):
    def __init__(self, tls, session):
        self.tls = tls
        self.session = session
        self.channels = set()
        self.channels_lock = threading.Lock()
        super().__init__((session.bind_host, 0), _Handler)

    def get_request(self):
        raw, address = super().get_request()
        with raw, self.channels_lock:
            if self.session.allowed_peers is not None and address[0] not in self.session.allowed_peers:
                raise ConnectionAbortedError("session peer outside the benchmark")
            if self.session.stopping.is_set() or len(self.channels) >= MAX_CHANNELS:
                raise ConnectionAbortedError("session listener at capacity or stopping")
            raw.settimeout(2)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            channel = self.tls.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
            self.channels.add(channel)
        return channel, address

    def close_request(self, request):
        with self.channels_lock:
            self.channels.discard(request)
        super().close_request(request)

    def interrupt_reads(self):
        with self.channels_lock:
            for channel in self.channels:
                try:
                    socket.socket.shutdown(channel, socket.SHUT_RDWR)
                except OSError:
                    pass

    def service_actions(self):
        with self.session.lock:
            self.session.expire()


class SessionExit:
    def __init__(self, origin_port, tempdir, token, *, ttl=15, bind_host=HOST, allowed_peers=None):
        if not isinstance(token, bytes) or len(token) != 32:
            raise ValueError("session token must be 32 bytes")
        if not isinstance(origin_port, int) or not 1 <= origin_port <= 65535:
            raise ValueError("invalid origin port")
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("ttl must be a finite positive duration")
        if bind_host != HOST and not allowed_peers:
            raise ValueError("an external session bind requires explicit benchmark peers")
        self.bind_host = bind_host
        self.allowed_peers = None if allowed_peers is None else frozenset(allowed_peers)
        self.origin_port = origin_port
        self.tempdir = Path(tempdir)
        self._token = token
        self.ttl = ttl
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self._origin = None
        self._owner = None
        self._control = None
        self._control_epoch = 0
        self._standby_opens = 0
        self._standby_queries = 0
        self._standby_promotions = 0
        self._epoch = 0
        self._path_marker = 0
        self._reverse_marker = 0
        self._reverse_pending = False
        self._notifications = False
        self._attachments = []
        self._attach_sources = []
        self._retryable_resume = None
        self._resume_rebinds = 0
        self._resume_rebind_source = None
        self._up = 0
        self._down = 0
        self._down_read = 0
        self._pending = b""
        self._last_seen = 0.0
        self._terminal = None

    def __enter__(self):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.set_alpn_protocols([CONTROL_ALPN, RESUME_ALPN])
        tls.load_cert_chain(self.tempdir / "server.crt", self.tempdir / "server.key")
        self._listener = _Listener(tls, self)
        # The owner thread alone writes to its TLS stream, including reverse path probes.
        self.wake_reader, self._wake_writer = socket.socketpair()
        self.port = self._listener.server_address[1]
        self._thread = threading.Thread(
            target=self._listener.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="session-exit",
        )
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.stopping.set()
        self._listener.interrupt_reads()
        self._listener.shutdown()
        self._thread.join()
        self._listener.server_close()
        self.wake_reader.close()
        self._wake_writer.close()
        with self.lock:
            self._finish("shutdown")

    def _finish(self, reason):
        if self._terminal is None:
            self._terminal = reason
            self._owner = None
            self._retire_control()
            self._retryable_resume = None
            self._pending = b""
            if self._origin is not None:
                self._origin.close()
                self._origin = None

    def expire(self):
        if self._origin is not None and time.monotonic() - self._last_seen >= self.ttl:
            self._finish("ttl")

    def _ack_down(self, ack):
        if not self._down <= ack <= self._down + len(self._pending):
            raise FrameError("invalid downstream acknowledgement")
        self._pending = self._pending[ack - self._down:]
        self._down = ack

    def open_control(self, channel, frame):
        op, epoch, pos, ack, token = frame
        self.expire()
        if (op != "H" or not hmac.compare_digest(token, self._token)
                or self._owner is None or self._terminal is not None or self.stopping.is_set()
                or (epoch, pos, ack) != (self._epoch, 0, 0) or self._control is not None):
            raise FrameError("standby authentication refused")
        self._control = channel
        self._control_epoch = epoch
        self._standby_opens += 1

    def _retire_control(self, new_owner=None):
        control = self._control
        self._control = None
        if control is not None and control is not new_owner:
            try:
                socket.socket.shutdown(control, socket.SHUT_RDWR)
            except OSError:
                pass

    def path_status(self, frame):
        _, epoch, pos, ack, token = frame
        self.expire()
        if (not hmac.compare_digest(token, self._token) or self._origin is None
                or self._terminal is not None or self.stopping.is_set()
                or epoch != self._epoch or ack != 0 or (pos and not self._notifications)):
            raise FrameError("invalid status query")
        if pos > self._reverse_marker:
            self._reverse_marker = pos
            if not self._reverse_pending:
                self._wake_writer.send(b"x")
                self._reverse_pending = True
        return "S", epoch, self._path_marker, self._up

    def mark_path(self, channel, frame):
        _, epoch, marker, ack, _ = frame
        self.expire()
        if (channel is not self._owner or epoch != self._epoch or self._terminal is not None
                or self.stopping.is_set() or marker <= self._path_marker or ack != 0):
            raise FrameError("invalid path marker")
        self._path_marker = marker
        self._retryable_resume = None

    def attach(self, channel, frame, peer_ip):
        op, epoch, pos, ack, payload = frame
        notifications = op in ("o", "r", "T")
        op = op.upper()
        self.expire()
        if (op not in ("O", "R", "T") or not hmac.compare_digest(payload[:32], self._token)
                or self._terminal is not None or self.stopping.is_set()):
            raise FrameError("attachment refused")
        retryable = None
        if op == "T":
            protocol = channel.selected_alpn_protocol()
            if (protocol not in (RESUME_ALPN, CONTROL_ALPN) or payload[-1] not in (1, 2)
                    or (protocol == CONTROL_ALPN and
                        (channel is not self._control or self._control_epoch != self._epoch
                         or epoch != self._epoch + 1 or payload[-1] != 1))):
                raise FrameError("unsupported resume attempt")
            request = (epoch, pos, ack, payload[32:48])
            if epoch == self._epoch:
                # Only the second carrier can replace the first, before it has
                # confirmed receipt of K by sending data, an ACK or a marker.
                if payload[-1] != 2 or self._retryable_resume != request:
                    raise FrameError("stale or different resume")
                self._retire_control()
                self._retryable_resume = None
                self._owner = channel
                self._last_seen = time.monotonic()
                self._resume_rebinds += 1
                self._resume_rebind_source = peer_ip
                return
            if payload[-1] == 1:
                retryable = request
        if len(self._attachments) >= MAX_ATTACHMENTS:
            raise FrameError("attachment limit reached")
        if op == "O":
            if self._epoch or (epoch, pos, ack) != (1, 0, 0):
                raise FrameError("invalid initial attachment")
            try:
                self._origin = socket.create_connection((HOST, self.origin_port), timeout=1)
                self._origin.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                self._finish("origin_error")
                raise
        else:
            if (self._origin is None or epoch != self._epoch + 1
                    or not self._up - MAX_DATA <= pos <= self._up):
                raise FrameError("invalid resume position or epoch")
            self._ack_down(ack)
        self._owner = channel
        if self._control is channel:
            self._standby_promotions += 1
        self._retire_control(new_owner=channel)
        self._retryable_resume = retryable
        self._epoch = epoch
        self._path_marker = 0
        self._notifications = notifications
        self._reverse_marker = 0
        self._reverse_pending = False
        self._attachments.append(epoch)
        self._attach_sources.append(peer_ip)
        self._last_seen = time.monotonic()

    def _send_attach_reply(self, channel, epoch):
        send_msg(channel, "K", epoch, self._down, self._up)
        return True

    def exchange(self, channel, frame):
        op, epoch, pos, ack, data = frame
        self.expire()
        if (self._terminal is not None or self.stopping.is_set()
                or channel is not self._owner or epoch != self._epoch):
            raise FrameError("stale or closed attachment")
        if op not in ("C", "D") or not pos <= self._up <= pos + len(data):
            raise FrameError("invalid operation or upstream window")
        self._ack_down(ack)
        self._retryable_resume = None
        self._last_seen = time.monotonic()
        if op == "C":
            self._finish("client_close")
        else:
            try:
                # A lost reply can cause a replay of bytes already on the origin socket.
                fresh = data[self._up - pos:]
                if fresh:
                    self._origin.sendall(fresh)
                    self._up += len(fresh)
                if not self._pending and select.select([self._origin], [], [], 0)[0]:
                    self._pending = self._origin.recv(MAX_DATA)
                    self._down_read += len(self._pending)
                    if not self._pending:
                        self._finish("origin_eof")
            except OSError:
                # sendall can fail after a partial write. Never retry on a new origin.
                self._finish("origin_error")
                raise
        if self._terminal is not None:
            send_msg(channel, "C", epoch, self._down, self._up)
            return False
        send_msg(channel, "D", epoch, self._down, self._up, self._pending)
        return True

    def snapshot(self):
        with self.lock:
            return {
                "epoch": self._epoch,
                "attachments": list(self._attachments),
                "attach_sources": list(self._attach_sources),
                "resume_rebinds": self._resume_rebinds,
                "resume_rebind_source": self._resume_rebind_source,
                "standby_opens": self._standby_opens,
                "standby_queries": self._standby_queries,
                "standby_promotions": self._standby_promotions,
                "up_bytes": self._up,
                "down_acked": self._down,
                "down_bytes": self._down_read,
                "terminal_reason": self._terminal,
            }
