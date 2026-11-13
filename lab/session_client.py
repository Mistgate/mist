"""One loopback application stream over the experimental two-path session."""

import math
from collections import deque
from contextlib import contextmanager
from pathlib import Path
import secrets
import select
import socket
import ssl
import threading
import time

from lab.session_wire import CONTROL_ALPN, FrameError, MAX_DATA, RESUME_ALPN, recv_msg, send_msg


_HEARTBEAT = 1.0  # Seconds of inactivity before checking the path.
MIN_SUSPECT = 0.025
DEFAULT_CONFIRM_FLOOR = 0.480
_PROBE_BUDGET = 0.10
_WARM_SAMPLES = 4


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
    context.set_alpn_protocols([alpn])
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
                 confirm_floor=DEFAULT_CONFIRM_FLOOR, standby="warm"):
        self._ports = tuple(ports)
        if len(self._ports) != 2 or any(not 0 < p < 65536 for p in self._ports):
            raise ValueError("expected two loopback TCP entry ports")
        if len(token) != 32 or not isinstance(token, bytes):
            raise ValueError("expected a 32-byte session token")
        if not math.isfinite(path_timeout) or path_timeout <= 0:
            raise ValueError("path_timeout must be positive and finite")
        if not math.isfinite(confirm_floor) or confirm_floor <= 0:
            raise ValueError("confirm_floor must be positive and finite")
        if standby not in ("cold", "warm"):
            raise ValueError("standby must be cold or warm")
        self._tls = _tls_context(tempdir, RESUME_ALPN)
        self._control_tls = _tls_context(tempdir, CONTROL_ALPN) if adaptive and standby == "warm" else None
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
        self._lock = threading.Lock()
        self._events = deque(maxlen=64)
        self._error = None
        self._epoch = 0
        self._up = 0
        self._down = 0
        self._pending = b""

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
                "upstream_acked": self._up,
                "downstream_delivered": self._down,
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

    def _serve(self):
        try:
            while not self._stop.is_set():
                try:
                    app, _ = self._listener.accept()
                except TimeoutError:
                    continue
                with app:
                    # Limit delivery time to the local app as well as to the exit.
                    app.settimeout(self._timeout)
                    app.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self._run(app)
                return
        except (OSError, ValueError) as exc:
            with self._lock:
                self._error = f"{type(exc).__name__}: {exc}"
        finally:
            self._close_control()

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
        deadline = time.monotonic() + min(self._timeout, 1.0)
        timing = {}
        probe = None
        try:
            with _timed(timing, "tcp_ms"):
                raw = socket.create_connection(("127.0.0.1", self._ports[1]), _remaining(deadline))
            with raw, _timed(timing, "tls_ms"):
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.settimeout(_remaining(deadline))
                probe = self._control_tls.wrap_socket(raw, server_hostname="localhost")
            if probe.selected_alpn_protocol() != CONTROL_ALPN:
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

    def _attach(self, port, epoch):
        up, down = self._up, self._down
        resume = epoch != 1
        operation_id = secrets.token_bytes(16) if resume else b""
        deadline = time.monotonic() + self._timeout * (2 if resume else 1)
        attempt = 1
        while True:
            attempt_end = min(deadline, time.monotonic() + self._timeout)
            channel = None
            if resume and attempt == 1:
                with self._lock:
                    if self._prep_error:
                        raise self._prep_error
                    channel, self._control = self._control, None
                    if channel is not None:
                        self._control_counts["warm_resumes"] += 1
            prepared = channel is not None
            if not prepared:
                channel = self._connect_tls(port, attempt_end)
            op = "o"
            try:
                body = self._token
                if resume:
                    op = "T" if prepared or channel.selected_alpn_protocol() == RESUME_ALPN else "r"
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
                    self._epoch = epoch
                    self._up = ack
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
        for epoch, port in enumerate(self._ports, 1):
            if epoch == 2:
                self._prep_stop.set()
                with self._lock:
                    self._failover_attempts += 1
            self._event("attempt", epoch)
            try:
                channel = self._attach(port, epoch)
            except OSError as exc:
                if _fatal_tls(exc):
                    raise
                self._event("path_failed", epoch, reason=type(exc).__name__)
                if epoch == 2:
                    raise
                continue
            with channel:
                ack_due = False
                while not self._stop.is_set():
                    self._maybe_prepare()
                    if not self._pending:
                        # Wake on app input or an exit notification. TLS may
                        # already have decrypted a frame beyond the last one.
                        wait = 0 if ack_due or channel.pending() else _HEARTBEAT
                        readable, _, _ = select.select([app, channel], [], [], wait)
                        if self._stop.is_set():
                            return
                        if app in readable:
                            self._pending = app.recv(MAX_DATA)
                            if not self._pending:
                                send_msg(channel, "C", epoch, self._up, self._down)
                                self._event("app_closed", epoch)
                                return
                    try:
                        started = time.monotonic()
                        send_msg(channel, "D", epoch, self._up, self._down, self._pending)
                        kind, seen_epoch, pos, ack, data = self._receive_reply(channel, epoch)
                    except OSError as exc:
                        if _fatal_tls(exc):
                            raise
                        self._event("path_failed", epoch, reason=type(exc).__name__)
                        if epoch == 2:
                            raise
                        break
                    if kind not in ("D", "C") or seen_epoch != epoch or pos != self._down:
                        raise FrameError("wrong response kind, epoch or downstream position")
                    if ack != self._up + len(self._pending):
                        raise FrameError("exit acknowledged a different upstream position")
                    if self._adaptive and epoch == 1 and self._pending:
                        self._sample(time.monotonic() - started)
                    # A failed local send is terminal: the local TCP socket might
                    # already have accepted part of the chunk.
                    if data:
                        app.sendall(data)
                    with self._lock:
                        self._up = ack
                        self._down += len(data)
                    # Promptly release the exit's downstream buffer and let the
                    # next chunk through, even if our application has no input.
                    ack_due = bool(data)
                    self._pending = b""
                    if kind == "C":
                        self._event("exit_closed", epoch)
                        return
                if self._stop.is_set():
                    return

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
                frame = recv_msg(channel)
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
        self._marker += 1
        with self._lock:
            prepared = self._control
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
                budget = min(0.2, max(budget, 1.5 * self._auth_rtt + 0.01))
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
