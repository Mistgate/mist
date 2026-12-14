"""One loopback application stream over the experimental two-path session."""

import math
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import copy
from pathlib import Path
import secrets
import select
import socket
import ssl
import threading
import time

from lab.session_wire import (
    BULK_ALPN, BULK_CONTROL_ALPN, STREAM_PROTOCOLS,
    CONTROL_ALPN, FrameError, MAX_DATA, RECORD_FIT_DATA, RESUME_ALPN, STREAM_ALPN, STREAM_CONTROL_ALPN,
    recv_msg, send_msg,
)


_HEARTBEAT = 1.0  # Seconds of inactivity before checking the path.
DEFAULT_STREAM_PROBE_INTERVAL = 0.1
_STREAM_ACTIVE_WINDOW = 1.0
MIN_SUSPECT = 0.025
DEFAULT_CONFIRM_FLOOR = 0.480
DEFAULT_OPEN_TIMEOUT = 1.5
_PROBE_BUDGET = 0.10
_WARM_SAMPLES = 4
_WARM_PROBE_MAX = 0.2
_FLOW_POLL = 0.05


class _EarlyFailover(TimeoutError):
    """Both directions of A lacked fresh evidence while B could reach the exit."""


class _OwnerReady(Exception):
    """TCP or buffered TLS input on A interrupted a read-only standby query."""


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("session reply deadline exceeded")
    return left


def _readable(channel, timeout):
    return channel.pending() or select.select([channel], [], [], timeout)[0]


def _fatal_tls(error):
    return isinstance(error, ssl.SSLError) and not isinstance(error, (ssl.SSLZeroReturnError, ssl.SSLEOFError))


@contextmanager
def _timed(details, name):
    started = time.monotonic()
    try:
        yield
    finally:
        details[name] = round(1000 * (time.monotonic() - started), 3)


def _tls_context(directory, alpn):
    context = ssl.create_default_context(cafile=str(Path(directory) / "server.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(alpn)
    return context


class _StandbyIO:
    """Run bounded nonblocking I/O on B while one session worker watches A."""

    def __init__(self, owner, deadline):
        self.owner = owner
        self.deadline = deadline
        self.write_attempted = False

    def wait(self, sock, *, write):
        if self.owner.pending():
            raise _OwnerReady()
        readers = [self.owner] if write else [self.owner, sock]
        ready, writable, errors = select.select(readers, [sock] if write else [], [sock],
                                                _remaining(self.deadline))
        if self.owner in ready:
            raise _OwnerReady()
        if not (ready or writable or errors):
            raise TimeoutError("standby query deadline exceeded")

    def connect(self, raw, address):
        raw.setblocking(False)
        try:
            raw.connect(address)
        except (BlockingIOError, InterruptedError):
            self.wait(raw, write=True)
            error = raw.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if error:
                raise OSError(error, "standby TCP connection failed")

    def tls_call(self, operation, *args, writing=False):
        while True:
            _remaining(self.deadline)
            if _readable(self.owner, 0):
                raise _OwnerReady()
            try:
                if writing:
                    self.write_attempted = True
                return operation(*args)
            except ssl.SSLWantReadError:
                self.wait(self.probe, write=False)
            except ssl.SSLWantWriteError:
                self.wait(self.probe, write=True)

    def gettimeout(self):
        # recv_msg delegates the single query-wide deadline to recv_into.
        return None

    def recv_into(self, view):
        return self.tls_call(self.probe.recv_into, view)

    def sendall(self, packet):
        view = memoryview(packet)
        while view:
            count = self.tls_call(self.probe.send, view, writing=True)
            if not count:
                raise ConnectionError("standby channel closed")
            view = view[count:]


class SessionClient:
    """Keep one local application socket while trying entry A, then entry B."""

    def __init__(self, ports, tempdir, token, *, path_timeout=0.6, adaptive=True,
                 confirm_floor=DEFAULT_CONFIRM_FLOOR, standby="warm",
                 stream_probe_interval=DEFAULT_STREAM_PROBE_INTERVAL, fit_tls_record=False,
                 bulk_download=False, open_timeout=DEFAULT_OPEN_TIMEOUT):
        self._ports = tuple(ports)
        if len(self._ports) not in (1, 2) or any(not 0 < p < 65536 for p in self._ports):
            raise ValueError("expected one or two loopback TCP entry ports")
        adaptive = adaptive and len(self._ports) == 2
        if len(token) != 32 or not isinstance(token, bytes):
            raise ValueError("expected a 32-byte session token")
        if not math.isfinite(path_timeout) or path_timeout <= 0:
            raise ValueError("path_timeout must be positive and finite")
        if not math.isfinite(open_timeout) or open_timeout <= 0:
            raise ValueError("open_timeout must be positive and finite")
        if not math.isfinite(confirm_floor) or confirm_floor <= 0:
            raise ValueError("confirm_floor must be positive and finite")
        if standby not in ("cold", "warm"):
            raise ValueError("standby must be cold or warm")
        if not math.isfinite(stream_probe_interval) or not 0 < stream_probe_interval <= _HEARTBEAT:
            raise ValueError("stream_probe_interval must be positive and at most one second")
        owner_protocols = [STREAM_ALPN, RESUME_ALPN]
        if bulk_download:
            owner_protocols.insert(0, BULK_ALPN)
        self._tls = _tls_context(tempdir, owner_protocols)
        self._control_tls = _tls_context(tempdir, [STREAM_CONTROL_ALPN, CONTROL_ALPN]) if adaptive and standby == "warm" else None
        self._standby = standby
        self._control = None
        self._prep_worker = None
        self._prep_stop = threading.Event()
        self._prep_after = 0
        self._prep_error = None
        self._auth_rtt = 0.0
        self._last_repair = -math.inf
        self._control_counts = dict(prepare_attempts=0, prepared=0, prepare_failures=0, unsupported=0,
                                    warm_queries=0, cold_queries=0, discarded=0, warm_resumes=0)
        self._query_trace = {}
        self._token = token
        self._timeout = path_timeout
        self._open_timeout = max(path_timeout, open_timeout)
        self._open_rtt = 0.0
        self._initial_protocol = None
        self._adaptive = adaptive
        self._confirm_floor = confirm_floor
        self._rtt = None
        self._variation = 0.0
        self._samples = 0
        self._queries = 0
        self._failover_attempts = 0
        self._resume_attempts = 0
        self._resume_retries = 0
        self._marker = 0
        self._reverse_seen = 0
        self._stop = threading.Event()
        self._start = time.monotonic()
        self._on_path_event = None
        self._lock = threading.Lock()
        self._events = deque(maxlen=64)
        self._error = None
        self._epoch = 0
        self._up = 0
        self._down = 0
        self._pending = b""
        self._stream = False
        self._bulk_download = False
        self._control_protocol = CONTROL_ALPN
        self._delivery = b""
        self._app_eof = False
        self._remote_eof = False
        self._fin_confirmed = False
        self._delivery_peak = 0
        self._stream_probe_interval = stream_probe_interval
        self._fit_tls_record = fit_tls_record
        self._stream_read_limit = RECORD_FIT_DATA if fit_tls_record else MAX_DATA
        self._full_source_reads = 0
        self._downstream_seen_end = 0
        self._downstream_progress_at = -math.inf
        self._stream_timer_polls = 0

    def __enter__(self):
        self._listener = socket.create_server(("127.0.0.1", 0), backlog=1)
        self._listener.settimeout(0.05)
        self.port = self._listener.getsockname()[1]
        self._start = time.monotonic()
        self._worker = threading.Thread(target=self._serve, name="mist-session-client")
        self._worker.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._worker.join()
        self._listener.close()

    def snapshot(self):
        with self._lock:
            return {
                "epoch": self._epoch,
                "open_timeout_seconds": self._open_timeout,
                "open_rtt_ms": round(self._open_rtt * 1000, 3) if self._open_rtt else None,
                "upstream_acked": self._up,
                "downstream_delivered": self._down,
                "stream_mode": self._stream,
                "bulk_download": self._bulk_download,
                "fit_tls_record": self._fit_tls_record,
                "full_source_reads": self._full_source_reads,
                "stream_probe_interval_seconds": self._stream_probe_interval,
                "stream_active_window_seconds": _STREAM_ACTIVE_WINDOW,
                "downstream_progress_age_ms": (round(1000 * (time.monotonic() - self._downstream_progress_at), 3)
                                               if self._downstream_seen_end else None),
                "stream_timer_polls": self._stream_timer_polls,
                "upstream_pending": len(self._pending),
                "downstream_buffered": len(self._delivery),
                "downstream_buffer_peak": self._delivery_peak,
                "up_fin": self._app_eof,
                "down_fin": self._remote_eof,
                "error": self._error,
                "adaptive": self._adaptive,
                "suspect_floor_seconds": MIN_SUSPECT,
                "suspect_seconds": self._suspect_window() if self._samples >= _WARM_SAMPLES else None,
                "confirm_floor_seconds": self._confirm_floor,
                "rtt_samples": self._samples,
                "standby_queries": self._queries,
                "failover_attempts": self._failover_attempts,
                "standby_mode": self._standby,
                "standby_control": {**self._control_counts, "ready": self._control is not None,
                                    "auth_rtt_ms": round(self._auth_rtt * 1000, 3) if self._auth_rtt else None,
                                    "disabled_reason": type(self._prep_error).__name__ if self._prep_error else None},
                "resume_attempts": self._resume_attempts,
                "resume_retries": self._resume_retries,
                "events": [event.copy() for event in self._events],
            }

    def _event(self, name, epoch, **details):
        with self._lock:
            self._events.append({
                "event": name, "epoch": epoch,
                "elapsed_ms": round((time.monotonic() - self._start) * 1000, 3),
                **details,
            })
        if self._on_path_event is not None and name in ("attached", "path_failed"):
            self._on_path_event(name, epoch)

    def _serve(self):
        try:
            while not self._stop.is_set():
                try:
                    app, _ = self._listener.accept()
                except TimeoutError:
                    continue
                with app:
                    self.run_socket(app)
                return
        except (OSError, ValueError) as exc:
            with self._lock:
                self._error = f"{type(exc).__name__}: {exc}"

    def run_socket(self, app, *, stop_event=None, on_path_event=None):
        """Run this single-use session on a caller-owned, accepted TCP socket."""
        if stop_event is not None:
            self._stop = stop_event
        self._on_path_event = on_path_event
        try:
            app.settimeout(self._timeout)
            app.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._run(app)
        finally:
            self._close_control()
            # The original exception can acquire new frames as it propagates
            # to the caller. Keep a detached copy for snapshot diagnostics.
            if self._prep_error is not None:
                self._prep_error = copy(self._prep_error)

    def _close_control(self):
        self._prep_stop.set()
        if self._prep_worker is not None:
            self._prep_worker.join()
        with self._lock:
            channel, self._control = self._control, None
        if channel is not None:
            channel.close()

    def _maybe_prepare(self):
        if self._control_tls is None or self._prep_stop.is_set():
            return
        with self._lock:
            if (self._prep_error or self._control is not None or time.monotonic() < self._prep_after
                    or self._prep_worker is not None and self._prep_worker.is_alive()):
                return
            self._control_counts["prepare_attempts"] += 1
        self._prep_worker = threading.Thread(target=self._prepare, name="mist-standby-prepare")
        self._prep_worker.start()

    def _prepare(self):
        # This worker never touches A and relinquishes B before the session worker uses it.
        deadline = time.monotonic() + min(self._open_timeout, DEFAULT_OPEN_TIMEOUT)
        timing = {}
        probe = None
        try:
            with _timed(timing, "tcp_ms"):
                raw = socket.create_connection(("127.0.0.1", self._ports[1]), _remaining(deadline))
            with raw, _timed(timing, "tls_ms"):
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.settimeout(_remaining(deadline))
                probe = self._control_tls.wrap_socket(raw, server_hostname="localhost")
            expected = self._control_protocol
            if probe.selected_alpn_protocol() != expected:
                with self._lock:
                    self._control_counts["unsupported"] += 1
                    self._prep_after = math.inf
                self._event("standby_prepare", 1, result="unsupported", **timing)
                return
            with _timed(timing, "auth_ms"):
                probe.settimeout(_remaining(deadline))
                send_msg(probe, "H", 1, 0, 0, self._token)
                probe.settimeout(_remaining(deadline))
                if recv_msg(probe) != ("J", 1, 0, 0, b""):
                    raise FrameError("invalid standby control authentication")
            probe.setblocking(False)
            with self._lock:
                if self._prep_stop.is_set() or self._prep_error:
                    return
                self._control, probe = probe, None
                self._auth_rtt = timing["auth_ms"] / 1000
                self._control_counts["prepared"] += 1
            self._event("standby_prepare", 1, result="ready", **timing)
        except (OSError, ValueError) as exc:
            with self._lock:
                self._control_counts["prepare_failures"] += 1
                self._prep_after = time.monotonic() + 1.0
                if _fatal_tls(exc) or isinstance(exc, FrameError):
                    self._prep_error = exc
            self._event("standby_prepare", 1, result="unavailable", reason=type(exc).__name__, **timing)
        finally:
            if probe is not None:
                probe.close()

    def _disable_standby(self, exc):
        # Do not act on a questionable status. Keep A alive; block any promotion to B.
        with self._lock:
            self._prep_error = exc
            probe, self._control = self._control, None
        if probe is not None:
            probe.close()

    def _repair_standby(self):
        # Permit one immediate replacement of a formerly ready channel while A is still deciding.
        # Further replacements are spaced out; a failed handshake also sets its own backoff.
        with self._lock:
            now = time.monotonic()
            self._prep_after = max(self._prep_after, self._last_repair + 1.0)
            if now >= self._prep_after:
                self._last_repair = now
        self._maybe_prepare()

    def _connect_tls(self, port, deadline):
        with socket.create_connection(("127.0.0.1", port), _remaining(deadline)) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.settimeout(_remaining(deadline))
            return self._tls.wrap_socket(raw, server_hostname="localhost")

    def _attach(self, port, epoch, *, recover_open=False):
        up, down = self._up, self._down
        resume = epoch != 1 and not recover_open
        operation_id = secrets.token_bytes(16) if resume else b""
        # A cold attempt includes TLS and one request/reply. Reserve up to
        # three observed RTTs without lengthening the active path detector.
        with self._lock:
            rtt = max(self._open_rtt, self._auth_rtt, self._rtt or 0)
        budget = min(self._open_timeout, max(self._timeout, 3 * rtt)) if resume else self._open_timeout
        deadline = time.monotonic() + budget * (2 if resume else 1)
        attempt = 1
        while True:
            channel = None
            if resume and attempt == 1:
                with self._lock:
                    if self._prep_error:
                        raise self._prep_error
                    channel, self._control = self._control, None
                    if channel is not None:
                        self._control_counts["warm_resumes"] += 1
            prepared = channel is not None
            attempt_end = min(deadline, time.monotonic() + (self._timeout if prepared else budget))
            if not prepared:
                channel = self._connect_tls(port, attempt_end)
            op = "I" if recover_open else "o"
            try:
                body = self._token
                protocol = channel.selected_alpn_protocol()
                stream = protocol in STREAM_PROTOCOLS
                bulk = protocol in (BULK_ALPN, BULK_CONTROL_ALPN)
                if recover_open:
                    if (protocol not in (STREAM_ALPN, RESUME_ALPN, BULK_ALPN)
                            or (self._initial_protocol is not None and protocol != self._initial_protocol)):
                        raise FrameError("initial recovery changed stream capabilities")
                    self._event("recover_open", epoch)
                elif not resume:
                    self._initial_protocol = protocol
                if resume and (stream != self._stream or bulk != self._bulk_download):
                    raise FrameError("session stream capability changed on resume")
                if resume:
                    op = "T" if prepared or protocol in (STREAM_ALPN, RESUME_ALPN, BULK_ALPN) else "r"
                    if attempt == 2 and op != "T":
                        raise FrameError("resume capability lost on retry")
                    if op == "T":
                        body += operation_id + bytes([attempt])
                    with self._lock:
                        self._resume_attempts += 1
                        self._resume_retries += int(attempt == 2)
                    self._event("resume_attempt", epoch, attempt=attempt, operation=op,
                                carrier="prepared" if prepared else "fresh")
                    if attempt == 2:
                        self._event("resume_retry", epoch)
                channel.settimeout(_remaining(attempt_end))
                started = time.monotonic()
                send_msg(channel, op, epoch, up, down, body)
                channel.settimeout(_remaining(attempt_end))
                kind, seen_epoch, pos, ack, _ = recv_msg(channel)
                if kind != "K" or seen_epoch != epoch or pos != down:
                    raise FrameError("invalid attachment or downstream acknowledgement")
                if not up <= ack <= up + len(self._pending):
                    raise FrameError("exit acknowledged bytes outside the pending chunk")
                channel.settimeout(self._timeout)
                # Trim only after K. A lost K leaves both original offsets and
                # the pending bytes intact for the next authenticated carrier.
                self._pending = self._pending[ack - up:]
                with self._lock:
                    if not resume:
                        self._open_rtt = time.monotonic() - started
                    self._stream = stream
                    self._bulk_download = bulk
                    self._epoch = epoch
                    self._up = ack
                if not resume:
                    # Fix both channel profiles before the standby worker starts.
                    # A session opened through a legacy entry keeps that contract on B.
                    self._tls.set_alpn_protocols([protocol or RESUME_ALPN])
                    if self._control_tls is not None:
                        self._control_protocol = STREAM_CONTROL_ALPN if stream else CONTROL_ALPN
                        if bulk:
                            self._control_protocol = BULK_CONTROL_ALPN
                        self._control_tls.set_alpn_protocols([self._control_protocol])
                self._event("attached", epoch, upstream_acked=ack)
                return channel
            except BaseException as exc:
                channel.close()
                lost = isinstance(exc, (ConnectionError, TimeoutError, ssl.SSLEOFError, ssl.SSLZeroReturnError))
                if attempt != 1 or op != "T" or not lost:
                    raise
                self._event("resume_unconfirmed", epoch, reason=type(exc).__name__)
                attempt = 2

    def _run(self, app):
        if self._run_path(app, self._ports[0], 1) or len(self._ports) == 1 or self._stop.is_set():
            return
        # A failed TLS write can leave a per-thread socket error that interferes
        # with reads on an otherwise healthy B (observed on Alpine/OpenSSL).
        # Transfer ownership once, keeping the same offsets and prepared socket.
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="mist-recovery") as worker:
            worker.submit(self._run_path, app, self._ports[1], 2).result()

    def _run_path(self, app, port, epoch):
        """Return False when the application still needs a replacement path."""
        if self._stop.is_set():
            return True
        if epoch == 2:
            self._prep_stop.set()
            with self._lock:
                self._failover_attempts += 1
        self._event("attempt", epoch)
        try:
            channel = self._attach(port, epoch, recover_open=(epoch == 2 and self._epoch == 0))
        except OSError as exc:
            if _fatal_tls(exc):
                raise
            self._event("path_failed", epoch, reason=type(exc).__name__)
            if epoch == len(self._ports):
                raise
            return False
        with channel:
            if self._stream:
                return self._run_stream(app, channel, epoch)
            ack_due = False
            while not self._stop.is_set():
                self._maybe_prepare()
                if not self._pending:
                    # Wake on app input or an exit notification. TLS may
                    # already have decrypted a frame beyond the last one.
                    wait = 0 if ack_due or channel.pending() else _HEARTBEAT
                    readable, _, _ = select.select([app, channel], [], [], wait)
                    if self._stop.is_set():
                        return True
                    if app in readable:
                        try:
                            self._pending = app.recv(MAX_DATA)
                        except OSError:
                            self._abort(channel, epoch)
                            raise
                        if not self._pending:
                            send_msg(channel, "C", epoch, self._up, self._down)
                            self._event("app_closed", epoch)
                            return True
                try:
                    started = time.monotonic()
                    send_msg(channel, "D", epoch, self._up, self._down, self._pending)
                    kind, seen_epoch, pos, ack, data = self._receive_reply(channel, epoch)
                except OSError as exc:
                    if _fatal_tls(exc):
                        raise
                    self._event("path_failed", epoch, reason=type(exc).__name__)
                    if epoch == len(self._ports):
                        raise
                    return False
                if kind not in ("D", "C") or seen_epoch != epoch or pos != self._down:
                    raise FrameError("wrong response kind, epoch or downstream position")
                if ack != self._up + len(self._pending):
                    raise FrameError("exit acknowledged a different upstream position")
                if self._adaptive and epoch == 1 and self._pending:
                    self._sample(time.monotonic() - started)
                # A failed local send is terminal: the local TCP socket might
                # already have accepted part of the chunk.
                with self._lock:
                    self._up = ack
                if data:
                    try:
                        app.sendall(data)
                    except OSError:
                        self._abort(channel, epoch)
                        raise
                with self._lock:
                    self._down += len(data)
                # Promptly release the exit's downstream buffer and let the
                # next chunk through, even if our application has no input.
                ack_due = bool(data)
                self._pending = b""
                if kind == "C":
                    self._event("exit_closed", epoch)
                    return True
            return True

    def _stream_poll_delay(self, now):
        # Only new downstream bytes activate this shorter check interval. A
        # retained block replayed to a slow reader must not keep it active.
        if now - self._downstream_progress_at < _STREAM_ACTIVE_WINDOW:
            return self._stream_probe_interval
        return _HEARTBEAT

    def _run_stream(self, app, channel, epoch):
        """Keep one bounded block per direction while local sockets apply backpressure."""
        app.setblocking(False)
        next_request = time.monotonic()
        while not self._stop.is_set():
            self._maybe_prepare()
            readers = [channel]
            if not self._app_eof and not self._pending:
                readers.append(app)
            writable = [app] if self._delivery else []
            wait = min(_FLOW_POLL, max(0, next_request - time.monotonic()))
            ready, writable, _ = select.select(readers, writable, [], wait)
            changed = False
            if app in ready:
                try:
                    self._pending = app.recv(self._stream_read_limit)
                except BlockingIOError:
                    pass
                except OSError:
                    self._abort(channel, epoch)
                    raise
                else:
                    if len(self._pending) == self._stream_read_limit:
                        self._full_source_reads += 1
                    changed = True
                    if not self._pending:
                        self._app_eof = True
                        self._event("app_write_closed", epoch, upstream=self._up)
            if app in writable:
                try:
                    sent = app.send(self._delivery)
                except BlockingIOError:
                    pass
                except OSError:
                    self._abort(channel, epoch)
                    raise
                else:
                    if not sent:
                        self._abort(channel, epoch)
                        raise ConnectionError("application closed during delivery")
                    with self._lock:
                        self._delivery = self._delivery[sent:]
                        self._down += sent
                    changed = True
            if self._stop.is_set():
                break
            activity = changed or channel in ready or channel.pending()
            if not activity and time.monotonic() < next_request:
                continue
            operation = "D"
            if self._app_eof and not self._pending:
                operation = "F"
                if self._remote_eof and self._fin_confirmed:
                    operation = "C"
            previous_up = self._up
            sent_bytes = len(self._pending)
            try:
                started = time.monotonic()
                if not activity and operation != "C" and not self._pending:
                    with self._lock:
                        self._stream_timer_polls += 1
                send_msg(channel, operation, epoch, self._up, self._down, self._pending)
                kind, seen_epoch, pos, ack, data = self._receive_reply(channel, epoch)
            except OSError as exc:
                if _fatal_tls(exc):
                    raise
                self._event("path_failed", epoch, reason=type(exc).__name__)
                if epoch == len(self._ports):
                    raise
                return False
            if kind not in ("D", "E", "C") or seen_epoch != epoch or pos != self._down:
                raise FrameError("wrong stream response kind, epoch or downstream position")
            if not self._up <= ack <= self._up + sent_bytes:
                raise FrameError("exit acknowledged bytes outside the pending stream block")
            if self._remote_eof and kind == "D":
                raise FrameError("data response after downstream FIN")
            if self._delivery and (kind != "D" or data != self._delivery):
                raise FrameError("exit changed the retained downstream block")
            if operation == "C" and kind != "C":
                raise FrameError("exit did not acknowledge stream close")
            with self._lock:
                self._pending = self._pending[ack - self._up:]
                self._up = ack
                self._delivery = data
                self._delivery_peak = max(self._delivery_peak, len(data))
                new_downstream = bool(data) and pos + len(data) > self._downstream_seen_end
                if new_downstream:
                    self._downstream_seen_end = pos + len(data)
                    self._downstream_progress_at = time.monotonic()
            if self._adaptive and epoch == 1 and (ack > previous_up or new_downstream):
                self._sample(time.monotonic() - started)
            if operation == "F":
                self._fin_confirmed = True
            if kind == "E" and not self._remote_eof:
                self._remote_eof = True
                try:
                    app.shutdown(socket.SHUT_WR)
                except OSError:
                    self._abort(channel, epoch)
                    raise
                self._event("origin_write_closed", epoch, downstream=self._down)
            if kind == "C":
                self._event("exit_closed", epoch)
                return True
            delay = self._stream_poll_delay(time.monotonic())
            if self._pending:
                delay = _FLOW_POLL
            if (self._pending and ack > previous_up) or (self._remote_eof and self._fin_confirmed):
                delay = 0
            next_request = time.monotonic() + delay
        self._abort(channel, epoch)
        return True

    def _abort(self, channel, epoch):
        # A local socket error is terminal, even when both transports are
        # healthy. Never replay partially delivered bytes on another path.
        try:
            send_msg(channel, "C", epoch, self._up, self._down)
            self._receive_reply(channel, epoch)
        except (OSError, ValueError):
            pass

    def _receive_reply(self, channel, epoch):
        deadline = time.monotonic() + self._timeout
        try:
            if self._adaptive and epoch == 1 and self._samples >= _WARM_SAMPLES:
                self._check_stall(channel, epoch, deadline)
            # Once any TLS input is readable, finish the entire frame within
            # the original hard deadline. A partial frame cannot be restarted.
            notice_seen = False
            while True:
                channel.settimeout(_remaining(deadline))
                frame = recv_msg(channel, bulk_download=True) if self._bulk_download else recv_msg(channel)
                if frame[0] == "N":
                    if notice_seen or frame != ("N", epoch, 0, 0, b""):
                        raise FrameError("invalid origin-readiness notification")
                    notice_seen = True
                elif frame[0] == "V":
                    _, seen_epoch, marker, ack, data = frame
                    if (epoch != 1 or seen_epoch != epoch or ack or data
                            or not self._reverse_seen < marker <= self._marker):
                        raise FrameError("invalid owner path proof")
                    self._reverse_seen = marker
                    self._event("reverse_proof", epoch, marker=marker)
                else:
                    return frame
        finally:
            channel.settimeout(self._timeout)

    def _sample(self, seconds):
        with self._lock:
            if self._rtt is None:
                self._rtt = seconds
                self._variation = seconds / 2
            else:
                self._variation += (abs(seconds - self._rtt) - self._variation) / 4
                self._rtt += (seconds - self._rtt) / 8
            self._samples += 1

    def _suspect_window(self):
        return max(MIN_SUSPECT, self._rtt + 4 * self._variation)

    def _check_stall(self, channel, epoch, deadline):
        with self._lock:
            if self._prep_error:
                return
        suspect = self._suspect_window()
        confirm = max(self._confirm_floor, 2 * suspect)
        if confirm >= self._timeout:
            return
        started = deadline - self._timeout
        soft_deadline = started + suspect
        if _readable(channel, max(0, soft_deadline - time.monotonic())):
            return
        with self._lock:
            prepared = self._control
            # Timing out a status read consumes the warm connection. Keep it
            # for RESUME if even its measured RTT cannot fit the probe.
            if prepared is not None and self._auth_rtt + 0.01 >= _WARM_PROBE_MAX:
                return
        self._marker += 1
        confirm_deadline = None
        if prepared:
            # J already established support, so the two directional proofs can travel concurrently.
            confirm_deadline = self._send_marker(channel, epoch, started, deadline, suspect, confirm, True)
        query_started = time.monotonic()
        first_seen = self._query_marker(channel, epoch, deadline, self._marker)
        first_rtt = time.monotonic() - query_started
        if first_seen is None or (prepared and first_seen == self._marker) or _readable(channel, 0):
            return
        if confirm_deadline is None:
            confirm_deadline = self._send_marker(channel, epoch, started, deadline, suspect, confirm, False)
        if _readable(channel, max(0, min(confirm_deadline, deadline) - time.monotonic())):
            return
        with self._lock:
            same_prepared = prepared is not None and self._control is prepared
        remaining = max(0, deadline - time.monotonic())
        if same_prepared and first_rtt > min(_PROBE_BUDGET, remaining):
            self._event("final_query_skipped", epoch, reason="insufficient_status_budget",
                        first_status_ms=round(first_rtt * 1000, 3), remaining_ms=round(remaining * 1000, 3))
            return
        if confirm_deadline >= deadline:
            return
        seen = self._query_marker(channel, epoch, deadline, 0)
        if seen is not None and seen < self._marker and not _readable(channel, 0) and time.monotonic() < deadline:
            self._event("early_failover", epoch, marker=self._marker, exit_marker=seen)
            raise _EarlyFailover("neither direction of A delivered its progress marker")

    def _send_marker(self, channel, epoch, started, deadline, suspect, confirm, parallel):
        channel.settimeout(_remaining(deadline))
        send_msg(channel, "P", epoch, self._marker, 0)
        sent = time.monotonic()
        # B setup time must not consume A's opportunity to deliver a marker.
        until = max(started + confirm, sent + (confirm - suspect))
        self._event("marker_sent", epoch, marker=self._marker, parallel=parallel,
                    sent_ms=round((sent - started) * 1000, 3), suspect_ms=round(suspect * 1000, 3),
                    confirm_ms=round((until - started) * 1000, 3))
        return until

    def _query_marker(self, channel, epoch, deadline, challenge):
        phase = "before" if challenge else "after"
        trace = {"source": "cold", "tcp_ms": None, "tls_ms": None, "status_ms": None}
        self._query_trace = trace
        with self._lock:
            if self._prep_error:
                return None
            self._queries += 1
            budget = _PROBE_BUDGET
            if challenge and self._control is not None:
                budget = min(_WARM_PROBE_MAX, max(budget, 1.5 * self._auth_rtt + 0.01))
        query_end = min(deadline, time.monotonic() + budget)
        trace["budget_ms"] = round(1000 * max(0, query_end - time.monotonic()), 3)
        try:
            with _timed(trace, "total_ms"):
                seen, ack = self._query_exit(channel, epoch, challenge, query_end)
        except _OwnerReady:
            self._event("standby_query", epoch, phase=phase, result="owner_ready", **trace)
            return None
        except FrameError as exc:
            self._disable_standby(exc)
            self._event("standby_query", epoch, phase=phase, result="invalid", reason=type(exc).__name__, **trace)
            return None
        except OSError as exc:
            if _fatal_tls(exc):
                self._disable_standby(exc)
                self._event("standby_query", epoch, phase=phase, result="invalid", reason=type(exc).__name__, **trace)
                return None
            self._event("standby_query", epoch, phase=phase, result="unavailable", reason=type(exc).__name__, **trace)
            return None
        self._event("standby_query", epoch, phase=phase, result="ok", challenge=challenge,
                    exit_marker=seen, upstream_acked=ack, **trace)
        return seen

    def _query_exit(self, channel, epoch, challenge, deadline):
        # A nonzero challenge asks for a reverse-path proof on A, without
        # letting B claim the session. A zero challenge only reads exit state.
        io = _StandbyIO(channel, deadline)
        trace = self._query_trace
        with self._lock:
            # Only a fully consumed, validated response leaves a carrier available for promotion.
            probe, self._control = self._control, None
            if probe is not None:
                self._control_counts["warm_queries"] += 1
        if probe is not None:
            trace["source"] = "warm"
            io.probe = probe
            try:
                with _timed(trace, "status_ms"):
                    result = self._status(io, epoch, challenge)
                with self._lock:
                    self._control = probe
                return result
            except BaseException as exc:
                if isinstance(exc, _OwnerReady) and not io.write_attempted:
                    with self._lock:
                        self._control = probe
                    trace["kept_before_write"] = True
                    raise
                # An attempted write, even SSLWantWrite, can have changed TLS state.
                probe.close()
                with self._lock:
                    self._control_counts["discarded"] += 1
                trace["discard_reason"] = type(exc).__name__
                if isinstance(exc, _OwnerReady) or (isinstance(exc, OSError) and not _fatal_tls(exc)):
                    self._repair_standby()
                if not isinstance(exc, OSError) or _fatal_tls(exc):
                    raise
                if time.monotonic() >= deadline or _readable(channel, 0):
                    raise
                trace["warm_status_ms"] = trace["status_ms"]
                trace["status_ms"] = None
                trace["source"] = "warm_then_cold"
        with self._lock:
            self._control_counts["cold_queries"] += 1
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with _timed(trace, "tcp_ms"):
                io.connect(raw, ("127.0.0.1", self._ports[1]))
            with self._tls.wrap_socket(raw, server_hostname="localhost", do_handshake_on_connect=False) as probe:
                io.probe = probe
                with _timed(trace, "tls_ms"):
                    io.tls_call(probe.do_handshake)
                with _timed(trace, "status_ms"):
                    return self._status(io, epoch, challenge)

    def _status(self, io, epoch, challenge):
        send_msg(io, "Q", epoch, challenge, 0, self._token)
        kind, seen_epoch, pos, ack, data = recv_msg(io)
        if (kind != "S" or seen_epoch != epoch or data
                or not 0 <= pos <= self._marker
                or not self._up <= ack <= self._up + len(self._pending)):
            raise FrameError("invalid exit state in standby reply")
        return pos, ack
