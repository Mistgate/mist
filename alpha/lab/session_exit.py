"""Session exit. One provisioned token owns at most one loopback origin socket."""

import hmac
import math
import os
import select
import socket
import socketserver
import ssl
import threading
import time
from pathlib import Path

from .session_wire import (
    BULK_ALPN, BULK_CONTROL_ALPN, BULK_DOWN_DATA, CONTROL_PROTOCOLS, STREAM_PROTOCOLS,
    CONTROL_ALPN, FrameError, MAX_DATA, RECORD_FIT_DATA, RESUME_ALPN, STREAM_ALPN, STREAM_CONTROL_ALPN,
    recv_msg, send_msg,
)


HOST = "127.0.0.1"
MAX_CHANNELS = 4
MAX_ATTACHMENTS = 2
# Bound the extra origin wait to a small request and one waiting writer per session.
SHORT_WRITE_BYTES = 2048
DEFAULT_REPLY_COALESCE_SECONDS = 0.0


def check_reply_coalesce(value):
    if not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= .005:
        raise ValueError("reply_coalesce_seconds must be between 0 and 0.005")
    return value


def check_bulk_read_bytes(value):
    if type(value) is not int or not MAX_DATA <= value <= BULK_DOWN_DATA:
        raise ValueError("bulk_read_bytes must be an integer from 16384 to 24576")
    return value


def server_tls(tempdir, *, bulk_download=False, additional_protocols=()):
    """Use the same TLS and negotiated protocol settings for standalone and shared listeners."""
    directory = Path(tempdir)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    protocols = [STREAM_CONTROL_ALPN, STREAM_ALPN, CONTROL_ALPN, RESUME_ALPN]
    if bulk_download:
        protocols[:0] = [BULK_CONTROL_ALPN, BULK_ALPN]
    tls.set_alpn_protocols(protocols + list(additional_protocols))
    tls.load_cert_chain(directory / "server.crt", directory / "server.key")
    return tls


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
        try:
            deadline = time.monotonic() + channel.gettimeout()
            channel.do_handshake()
            self.handle_protocol(channel, deadline)
        except (OSError, ValueError):
            # Losing a transport retains the origin and any unacknowledged data.
            return

    def handle_protocol(self, channel, deadline):
        session = None
        operation = None
        try:
            frame = recv_msg(channel)
            operation = frame[0]
            session = self.server.acquire_session(channel, frame)
            if channel.selected_alpn_protocol() in CONTROL_PROTOCOLS:
                frame = self.standby(session, channel, frame)
                operation = frame[0]
            elif frame[0] == "Q":
                # A status query never attaches this channel or extends the session TTL.
                with session.lock:
                    status = session.path_status(frame)
                send_msg(channel, *status)
                return
            with session.lock:
                session.attach(channel, frame, self.client_address[0])
                epoch = session._epoch
            confirmed = session._send_attach_reply(channel, epoch)
            with session.lock:
                if channel is not session._owner:
                    return
                notifications = session._notifications and confirmed
                origin = session._origin
                notified = notifications and (bool(session._pending) or session._down_fin)
                if notified:
                    session._notices_sent += 1
            if notified:
                send_msg(channel, "N", epoch, 0, 0)
            while not session.stopping.is_set():
                operation = None
                # SSL may already have decrypted bytes beyond the last frame.
                if notifications and not channel.pending():
                    readers = [channel, session.wake_reader]
                    if not notified and not session._down_fin:
                        readers.append(origin)
                    ready, _, _ = select.select(readers, [], [], 0.25)
                    reverse = None
                    notify = False
                    with session.lock:
                        if channel is not session._owner:
                            return
                        if session.wake_reader in ready:
                            session.wake_reader.recv(4096)
                            if session._reverse_pending:
                                reverse = session._reverse_marker
                                session._reverse_pending = False
                        if channel not in ready and origin in ready:
                            session._notices_sent += 1
                            notified = notify = True
                    if reverse is not None:
                        send_msg(channel, "V", epoch, reverse, 0)
                    if notify:
                        send_msg(channel, "N", epoch, 0, 0)
                    if channel not in ready:
                        continue
                frame = recv_msg(channel)
                operation = frame[0]
                with session.lock:
                    if frame[0] == "P":
                        session.mark_path(channel, frame)
                        continue
                    reply = session.exchange(channel, frame)
                    if reply[0] == "C":
                        # The shared sweeper can close the channel as soon
                        # as a terminal state becomes visible to it.
                        send_msg(channel, *reply)
                        return
                    # A data-bearing D has already told the client about this chunk.
                    notified = bool(session._pending)
                # The immutable reply belongs only to this channel/epoch. Slow
                # TLS writes cannot block a takeover, revocation or TTL expiry.
                if len(reply[-1]) > MAX_DATA:
                    send_msg(channel, *reply, bulk_download=True)
                else:
                    send_msg(channel, *reply)
        except (OSError, ValueError) as exc:
            self.server.protocol_error(channel, exc, operation)
            raise
        finally:
            if session is not None:
                try:
                    with session.lock:
                        if session._control is channel:
                            session._control = None
                finally:
                    self.server.release_session(channel, session)


class _Listener(socketserver.ThreadingTCPServer):
    request_handler = _Handler

    def __init__(self, tls, session, *, max_channels=MAX_CHANNELS, listen_port=0):
        if type(max_channels) is not int or max_channels <= 0:
            raise ValueError("max_channels must be a positive integer")
        self.tls = tls
        self.session = session
        self.max_channels = max_channels
        self.channels = set()
        self.channels_lock = threading.Lock()
        # Fixed-port exits can restart while closed connections are in TIME_WAIT on POSIX.
        if listen_port and os.name == "posix":
            self.allow_reuse_address = True
        super().__init__((session.bind_host, listen_port), self.request_handler)

    def acquire_session(self, channel, frame):
        return self.session

    def release_session(self, channel, session):
        pass

    def protocol_error(self, channel, exc, operation=None):
        pass

    def get_request(self):
        raw, address = super().get_request()
        with raw, self.channels_lock:
            if self.session.allowed_peers is not None and address[0] not in self.session.allowed_peers:
                raise ConnectionAbortedError("session peer outside the benchmark")
            if self.session.stopping.is_set() or len(self.channels) >= self.max_channels:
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
    def __init__(self, origin_port, tempdir, token, *, ttl=15, bind_host=HOST, allowed_peers=None,
                 reply_coalesce_seconds=DEFAULT_REPLY_COALESCE_SECONDS, fit_tls_record=False,
                 bulk_download=False, bulk_read_bytes=BULK_DOWN_DATA, allow_initial_recovery=False):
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
        self.reply_coalesce_seconds = check_reply_coalesce(reply_coalesce_seconds)
        self._fit_tls_record = fit_tls_record
        self._stream_read_limit = RECORD_FIT_DATA if fit_tls_record else MAX_DATA
        self._full_source_reads = 0
        self._allow_bulk_download = bulk_download
        self._bulk_read_bytes = check_bulk_read_bytes(bulk_read_bytes)
        self._bulk_download = False
        self._bulk_streak = 0
        self._bulk_reads = 0
        self._reply_wait_armed = True
        self._small_writes = self._piggybacked = self._waits = self._wait_hits = self._notices_sent = 0
        self._wait_elapsed = 0.0
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self._origin = None
        self._owner = None
        self._allow_initial_recovery = allow_initial_recovery
        self._unconfirmed_open = False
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
        self._stream = False
        self._up_fin = False
        self._down_fin = False
        self._last_seen = 0.0
        self._terminal = None
        self.wake_reader = None
        self._wake_writer = None

    def start_state(self):
        """Start per-session wakeup sockets without creating a listening port or thread."""
        if self.wake_reader is not None or self.stopping.is_set():
            raise RuntimeError("session state is already started or closed")
        # The owner thread alone writes to its TLS stream, including reverse path probes.
        self.wake_reader, self._wake_writer = socket.socketpair()
        return self

    def close_state(self):
        """Release per-session resources after all handlers using this state have stopped."""
        self.stopping.set()
        with self.lock:
            self._finish("shutdown")
        if self.wake_reader is not None:
            self.wake_reader.close()
            self._wake_writer.close()

    def __enter__(self):
        self._listener = _Listener(server_tls(self.tempdir, bulk_download=self._allow_bulk_download), self)
        try:
            self.start_state()
            self.port = self._listener.server_address[1]
            self._thread = threading.Thread(
                target=self._listener.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="session-exit",
            )
            self._thread.start()
        except BaseException:
            self._listener.server_close()
            self._listener.session = None
            self.close_state()
            raise
        return self

    def __exit__(self, *exc):
        self.stopping.set()
        self._listener.interrupt_reads()
        self._listener.shutdown()
        self._thread.join()
        self._listener.server_close()
        # The listener and request threads have stopped using the session.
        self._listener.session = None
        self.close_state()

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
        if self._bulk_download:
            # Grow only while the application promptly accepts whole large blocks.
            full = len(self._pending) >= self._stream_read_limit and ack == self._down + len(self._pending)
            prompt = time.monotonic() - self._last_seen <= 0.100
            self._bulk_streak = min(2, self._bulk_streak + 1) if full and prompt else 0
        self._pending = self._pending[ack - self._down:]
        self._down = ack

    def open_control(self, channel, frame):
        op, epoch, pos, ack, token = frame
        self.expire()
        protocol = channel.selected_alpn_protocol()
        if (op != "H" or not hmac.compare_digest(token, self._token)
                or self._owner is None or self._terminal is not None or self.stopping.is_set()
                or (epoch, pos, ack) != (self._epoch, 0, 0) or self._control is not None
                or self._stream != (protocol in (STREAM_CONTROL_ALPN, BULK_CONTROL_ALPN))
                or self._bulk_download != (protocol == BULK_CONTROL_ALPN)):
            raise FrameError("standby authentication refused")
        self._control = channel
        self._unconfirmed_open = False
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
        self._unconfirmed_open = False
        self._retryable_resume = None

    def attach(self, channel, frame, peer_ip):
        op, epoch, pos, ack, payload = frame
        notifications = op in ("o", "r", "T", "I")
        op = op.upper()
        self.expire()
        if (op not in ("O", "R", "T", "I") or not hmac.compare_digest(payload[:32], self._token)
                or self._terminal is not None or self.stopping.is_set()):
            raise FrameError("attachment refused")
        protocol = channel.selected_alpn_protocol()
        stream = protocol in STREAM_PROTOCOLS
        bulk = protocol in (BULK_ALPN, BULK_CONTROL_ALPN)
        if bulk and not self._allow_bulk_download:
            raise FrameError("extended downstream window unavailable")
        # A may have died either side of the initial OPEN commit. The same
        # one-use grant permits exactly one recovery on B, never a new service
        # socket for an already active, expired, or closed session.
        if op == "I":
            if ((epoch, pos, ack) != (2, 0, 0)
                    or protocol not in (STREAM_ALPN, BULK_ALPN, RESUME_ALPN)
                    or (self._epoch == 0 and not self._allow_initial_recovery)
                    or (self._epoch != 0 and not (self._epoch == 1 and self._unconfirmed_open))):
                raise FrameError("invalid initial recovery")
        opening = op == "O" or (op == "I" and self._epoch == 0)
        if not opening and (stream != self._stream or bulk != self._bulk_download):
            raise FrameError("resume changed stream capabilities")
        retryable = None
        if op == "T":
            if (protocol not in (RESUME_ALPN, CONTROL_ALPN, *STREAM_PROTOCOLS)
                    or payload[-1] not in (1, 2)
                    or (protocol in CONTROL_PROTOCOLS and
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
        if len(self._attachments) >= MAX_ATTACHMENTS or epoch > MAX_ATTACHMENTS:
            raise FrameError("attachment limit reached")
        if opening:
            if self._epoch or (op == "O" and (epoch, pos, ack) != (1, 0, 0)):
                raise FrameError("invalid initial attachment")
            try:
                self._origin = socket.create_connection((HOST, self.origin_port), timeout=1)
                self._origin.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if stream:
                    self._origin.setblocking(False)
            except OSError:
                self._finish("origin_error")
                raise
            self._stream = stream
            self._bulk_download = bulk
        else:
            if (self._origin is None or epoch != self._epoch + 1
                    or not self._up - MAX_DATA <= pos <= self._up):
                raise FrameError("invalid resume position or epoch")
            self._ack_down(ack)
            self._bulk_streak = 0
        self._owner = channel
        self._unconfirmed_open = op == "O"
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
        with self.lock:
            if self._owner is not channel or self._epoch != epoch:
                return False
            down, up = self._down, self._up
        send_msg(channel, "K", epoch, down, up)
        return True

    def exchange(self, channel, frame):
        op, epoch, pos, ack, data = frame
        self.expire()
        if (self._terminal is not None or self.stopping.is_set()
                or channel is not self._owner or epoch != self._epoch):
            raise FrameError("stale or closed attachment")
        if op not in ("C", "D", "F") or not pos <= self._up <= pos + len(data):
            raise FrameError("invalid operation or upstream window")
        fresh = data[self._up - pos:]
        if (op == "F" and (not self._stream or data)) or (self._up_fin and fresh):
            raise FrameError("write past upstream end or unsupported FIN")
        self._ack_down(ack)
        self._unconfirmed_open = False
        self._retryable_resume = None
        self._last_seen = time.monotonic()
        if op == "C":
            self._finish("stream_eof" if self._up_fin and self._down_fin else "client_close")
        else:
            try:
                # A lost reply can cause a replay of bytes already on the origin socket.
                if fresh:
                    if self._stream:
                        try:
                            written = self._origin.send(fresh)
                        except BlockingIOError:
                            written = 0
                        self._up += written
                    else:
                        self._origin.sendall(fresh)
                        self._up += len(fresh)
                if op == "F" and not self._up_fin:
                    self._origin.shutdown(socket.SHUT_WR)
                    self._up_fin = True
                if not self._pending and not self._down_fin:
                    self._read_origin(op == "D" and self._stream and self._notifications
                                      and 0 < len(data) <= SHORT_WRITE_BYTES and bool(fresh)
                                      and self._up == pos + len(data))
            except OSError:
                # sendall can fail after a partial write. Never retry on a new origin.
                self._finish("origin_error")
                raise
        if self._terminal is not None:
            return "C", epoch, self._down, self._up, b""
        return "E" if self._down_fin else "D", epoch, self._down, self._up, self._pending

    def _read_origin(self, short_write):
        # Try the normal immediate read first. A local responder may still be
        # waking up after its request was written; one bounded wait lets its
        # bytes ride the outgoing acknowledgement with the existing offsets.
        ready = select.select([self._origin], [], [], 0)[0]
        waited = False
        if short_write:
            self._small_writes += 1
            if not ready and self._reply_wait_armed and self.reply_coalesce_seconds:
                waited = True
                self._waits += 1
                start = time.monotonic()
                ready = select.select([self._origin], [], [], self.reply_coalesce_seconds)[0]
                self._wait_elapsed += time.monotonic() - start
                # A write-only stream pays at most once until a reply arrives.
                self._reply_wait_armed = False
        if not ready:
            return
        limit = self._stream_read_limit if self._stream else MAX_DATA
        if self._bulk_streak == 2:
            limit = self._bulk_read_bytes
        try:
            chunk = self._origin.recv(limit)
        except BlockingIOError:
            return  # A nonblocking read may become unavailable after select.
        self._pending = chunk
        self._down_read += len(chunk)
        if len(chunk) > MAX_DATA:
            self._bulk_reads += 1
        if self._stream and len(chunk) == limit:
            self._full_source_reads += 1
        if chunk:
            self._reply_wait_armed = True
            self._piggybacked += int(short_write)
            self._wait_hits += int(waited)
        elif self._stream:
            self._down_fin = True
        else:
            self._finish("origin_eof")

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
                "stream_mode": self._stream,
                "bulk_download": self._bulk_download,
                "bulk_read_bytes": self._bulk_read_bytes,
                "bulk_download_reads": self._bulk_reads,
                "fit_tls_record": self._fit_tls_record,
                "full_source_reads": self._full_source_reads,
                "reply_coalesce": {"seconds": self.reply_coalesce_seconds, "short_writes": self._small_writes,
                                   "piggybacked": self._piggybacked, "waits": self._waits,
                                   "wait_hits": self._wait_hits, "wait_elapsed_seconds": self._wait_elapsed,
                                   "notices_sent": self._notices_sent},
                "up_fin": self._up_fin,
                "down_fin": self._down_fin,
                "down_pending_bytes": len(self._pending),
                "terminal_reason": self._terminal,
            }
