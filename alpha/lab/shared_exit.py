"""One TLS listener serving bounded, independently provisioned session lifetimes."""

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import hmac
import math
from pathlib import Path
import secrets
import socket
import threading
import time

from .session_exit import (DEFAULT_REPLY_COALESCE_SECONDS, HOST, MAX_CHANNELS, SessionExit, _Handler, _Listener,
                           check_bulk_read_bytes, check_reply_coalesce, server_tls)
from .session_wire import BULK_DOWN_DATA, GRANT_ALPN, FrameError, read_grant_secret


DEFAULT_PROFILE_LIMIT = 32
DEFAULT_MAX_AGE = 24 * 60 * 60
REGISTRY_GRACE = 1.0
MAX_EVENT_BUCKETS = 256


def profile_tag(digest):
    """Local correlation label, distinct from the registry digest."""
    return hashlib.sha256(b"mist-profile\0" + digest).hexdigest()[:12]


@dataclass
class _Grant:
    token: bytes
    origin_port: int
    expires_at: float
    deadline: float
    owner_hash: bytes | None
    session: SessionExit | None = None
    channels: set = field(default_factory=set)
    stop_reason: str | None = None
    disposing: bool = False


class _SharedHandler(_Handler):
    def handle_protocol(self, channel, deadline):
        if channel.selected_alpn_protocol() != GRANT_ALPN:
            return super().handle_protocol(channel, deadline)
        pool = self.server.session
        try:
            key = read_grant_secret(channel, deadline)
        except OSError:
            pool.record_error("grant_incomplete")
            raise
        if pool.access_key is not None and not hmac.compare_digest(key, pool.access_key):
            pool.record_error("grant_denied")
            return
        try:
            token = pool.issue(pool.origin_port, owner_hash=hashlib.sha256(key).digest())
        except RuntimeError:
            # Denial, capacity and shutdown all end the single-request exchange.
            return
        channel.sendall(token)


class _SharedListener(_Listener):
    request_handler = _SharedHandler

    def __init__(self, tls, pool):
        super().__init__(tls, pool, max_channels=pool.max_channels, listen_port=pool.listen_port)

    def acquire_session(self, channel, frame):
        return self.session._acquire(channel, frame)

    def release_session(self, channel, session):
        self.session._release(channel)

    def protocol_error(self, channel, exc, operation=None):
        reason = "invalid_frame" if isinstance(exc, ValueError) else "path_error"
        if operation in ("R", "r", "T", "I"):
            reason = "resume_rejected" if isinstance(exc, ValueError) else "resume_interrupted"
        self.session.record_error(reason, channel)

    def get_request(self):
        try:
            return super().get_request()
        except ConnectionAbortedError:
            if not self.session.stopping.is_set():
                self.session.record_error("channel_rejected")
            raise

    def service_actions(self):
        self.session._sweep()


class SharedExit:
    """Provision a fresh one-use capability for each stream; issue another after it closes."""

    def __init__(self, tempdir, *, ttl=15, max_sessions=64, max_channels=256,
                 bind_host=HOST, allowed_peers=None, reply_coalesce_seconds=DEFAULT_REPLY_COALESCE_SECONDS,
                 fit_tls_record=False, bulk_download=False, bulk_read_bytes=BULK_DOWN_DATA,
                 listen_port=0, access_key=None, allowed_key_hashes=None, origin_port=None,
                 max_per_profile=None, max_session_age=DEFAULT_MAX_AGE):
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("ttl must be positive and finite")
        if type(max_sessions) is not int or max_sessions < 1 or type(max_channels) is not int or max_channels < 1:
            raise ValueError("session and channel limits must be positive integers")
        if max_per_profile is None:
            max_per_profile = min(DEFAULT_PROFILE_LIMIT, max(1, max_sessions // 2))
        if type(max_per_profile) is not int or not 1 <= max_per_profile <= max_sessions:
            raise ValueError("max_per_profile must be between 1 and max_sessions")
        if (type(max_session_age) not in (int, float)
                or not math.isfinite(max_session_age) or max_session_age <= 0):
            raise ValueError("max_session_age must be positive and finite")
        if bind_host != HOST and not allowed_peers:
            raise ValueError("an external bind requires explicit benchmark peers")
        if type(listen_port) is not int or not 0 <= listen_port <= 65535:
            raise ValueError("invalid listener port")
        if access_key is not None and allowed_key_hashes is not None:
            raise ValueError("choose one source of grant credentials")
        if (access_key is None and allowed_key_hashes is None) != (origin_port is None):
            raise ValueError("grant provisioning requires credentials and an origin port")
        if access_key is not None and (not isinstance(access_key, bytes) or len(access_key) != 32):
            raise ValueError("grant access key must be 32 bytes")
        if allowed_key_hashes is not None:
            self._check_hashes(allowed_key_hashes)
        if origin_port is not None:
            if type(origin_port) is not int or not 1 <= origin_port <= 65535:
                raise ValueError("invalid origin port")
            if bind_host != HOST:
                raise ValueError("grant provisioning requires a loopback listener")
        self.tempdir = Path(tempdir)
        self.ttl = ttl
        self.reply_coalesce_seconds = check_reply_coalesce(reply_coalesce_seconds)
        self.fit_tls_record = fit_tls_record
        self.bulk_download = bulk_download
        self.bulk_read_bytes = check_bulk_read_bytes(bulk_read_bytes)
        self.max_sessions = max_sessions
        self.max_per_profile = max_per_profile
        self.max_session_age = max_session_age
        self.max_channels = max_channels
        self.bind_host = bind_host
        self.listen_port = listen_port
        self.access_key = access_key
        self._legacy_digest = hashlib.sha256(access_key).digest() if access_key is not None else None
        self._allowed_key_hashes = allowed_key_hashes
        self._busy_until = None
        self.origin_port = origin_port
        self.allowed_peers = None if allowed_peers is None else frozenset(allowed_peers)
        self.stopping = threading.Event()
        self._lock = threading.Lock()
        self._entries = {}
        self._bound = {}
        self._running = False
        self._created = 0
        self._closed = 0
        self._grants_expired = 0
        self._terminal_counts = {}
        self._events = Counter()
        self._totals = Counter()

    def is_alive(self):
        return self._running and not self.stopping.is_set() and self._thread.is_alive()

    def _count(self, event, owner_hash=None, amount=1):
        """Under pool lock. Never retain unknown authentication attempts by key."""
        self._totals[event] += amount
        label = profile_tag(owner_hash) if owner_hash is not None else "-"
        if len(self._events) >= MAX_EVENT_BUCKETS and (label, event) not in self._events:
            label = "other"  # bounded by the fixed set of event names after this point
        self._events[label, event] += amount

    def record_error(self, event, channel=None):
        with self._lock:
            entry = self._bound.get(channel)
            self._count(event, entry.owner_hash if entry else None)

    def drain_events(self):
        """Drain aggregated events, retaining aggregate lifetime counters."""
        with self._lock:
            events, self._events = self._events, Counter()
            return events

    def __enter__(self):
        if self._running or self.stopping.is_set():
            raise RuntimeError("shared exit instances have one lifecycle")
        protocols = (GRANT_ALPN,) if self.origin_port is not None else ()
        tls = server_tls(self.tempdir, bulk_download=self.bulk_download, additional_protocols=protocols)
        self._listener = _SharedListener(tls, self)
        self.port = self._listener.server_address[1]
        self._thread = threading.Thread(target=self._listener.serve_forever,
                                        kwargs={"poll_interval": 0.05}, name="mist-shared-exit")
        self._running = True
        try:
            self._thread.start()
        except BaseException:
            self._running = False
            self._listener.server_close()
            self._listener.session = None
            raise
        return self

    def __exit__(self, *exc):
        self.stopping.set()
        self._listener.interrupt_reads()
        self._listener.shutdown()
        self._thread.join()
        self._listener.server_close()
        with self._lock:
            remaining = list(self._entries.values())
        for entry in remaining:
            self._retire(entry)
        with self._lock:
            self._entries.clear()
            self._bound.clear()
            self._running = False
        self._listener.session = None

    @staticmethod
    def _check_hashes(hashes):
        if not isinstance(hashes, frozenset) or any(not isinstance(h, bytes) or len(h) != 32 for h in hashes):
            raise ValueError("expected a frozenset of SHA-256 credential digests")

    def _grace_expired(self):
        return self._busy_until is not None and time.monotonic() >= self._busy_until

    def allowed_keys(self):
        """Credentials allowed to keep existing carriers, including a bounded BUSY grace."""
        with self._lock:
            if not self._running or self.stopping.is_set() or self._grace_expired():
                return frozenset()
            if self._legacy_digest is not None:
                return frozenset((self._legacy_digest,))
            return self._allowed_key_hashes or frozenset()

    def key_enabled(self, digest):
        """Authorize new carriers only from a currently readable snapshot."""
        if not isinstance(digest, bytes) or len(digest) != 32:
            return False
        with self._lock:
            if not self._running or self.stopping.is_set() or self._busy_until is not None:
                return False
            if self._legacy_digest is not None:
                return hmac.compare_digest(self._legacy_digest, digest)
            return self._allowed_key_hashes is not None and digest in self._allowed_key_hashes

    @staticmethod
    def _stop_locked(entry, reason):
        # A handler may already have passed the pool lookup and be waiting
        # for the session lock. Interrupt it before releasing the pool lock.
        if entry.stop_reason is None:
            entry.stop_reason = reason
            if entry.session is not None:
                entry.session.stopping.set()

    def registry_busy(self):
        """Deny issuance immediately. Only established sessions may survive transient contention."""
        retired = []
        with self._lock:
            if self._allowed_key_hashes is None:
                raise RuntimeError("this exit does not use a credential registry")
            self._count("registry_busy")
            if self._busy_until is not None:
                return  # repeated errors never extend the original deadline
            self._busy_until = time.monotonic() + REGISTRY_GRACE
            for entry in self._entries.values():
                if entry.session is None or entry.session._epoch == 0:
                    self._stop_locked(entry, "registry_busy")
                    retired.append(entry)
        for entry in retired:
            self._retire(entry)

    def replace_allowed_keys(self, hashes):
        """Apply a registry snapshot. Re-enabling a key only permits fresh grants."""
        self._check_hashes(hashes)
        with self._lock:
            if self._allowed_key_hashes is None:
                raise RuntimeError("this exit does not use a credential registry")
            expired = self._grace_expired()
            self._busy_until = None
            if not expired and hashes == self._allowed_key_hashes:
                return
            self._allowed_key_hashes = hashes
            retired = []
            for entry in self._entries.values():
                if expired or entry.owner_hash not in hashes:
                    self._stop_locked(entry, "registry_timeout" if expired else "revoked")
                    retired.append(entry)
        for entry in retired:
            self._retire(entry)

    def issue(self, origin_port, *, owner_hash=None):
        """Reserve one slot for an origin chosen by the local operator, with an unused-grant TTL."""
        if type(origin_port) is not int or not 1 <= origin_port <= 65535:
            raise ValueError("invalid origin port")
        if owner_hash is not None and (not isinstance(owner_hash, bytes) or len(owner_hash) != 32):
            raise ValueError("invalid owner digest")
        for attempt in range(2):
            with self._lock:
                if not self._running or self.stopping.is_set():
                    raise RuntimeError("shared exit is not running")
                if (self._busy_until is not None
                        or (self._allowed_key_hashes is not None and owner_hash not in self._allowed_key_hashes)
                        or (self._legacy_digest is not None and owner_hash != self._legacy_digest)):
                    self._count("grant_denied")
                    raise RuntimeError("grant credential denied")
                # Both unused grants and active sessions consume a profile slot,
                # including entries whose sockets have not yet been released.
                limited = (owner_hash is not None and
                           sum(e.owner_hash == owner_hash for e in self._entries.values()) >= self.max_per_profile)
                if not limited and len(self._entries) < self.max_sessions:
                    token = secrets.token_bytes(32)
                    while token in self._entries:
                        token = secrets.token_bytes(32)
                    now = time.monotonic()
                    self._entries[token] = _Grant(token, origin_port, now + self.ttl,
                                                  now + self.max_session_age, owner_hash)
                    self._count("grants", owner_hash)
                    return token
                if attempt:
                    self._count("profile_limit" if limited else "exit_limit", owner_hash)
            if attempt == 0:
                # Only an authorized request at capacity needs an off-cycle expiry sweep.
                self._sweep()
        raise RuntimeError("shared exit session capacity reached")

    def _acquire(self, channel, frame):
        operation, epoch, pos, ack, payload = frame
        if operation not in ("O", "o", "I", "R", "r", "T", "H", "Q"):
            raise FrameError("a session attachment must precede data")
        token = payload[:32]
        with self._lock:
            entry = self._entries.get(token)
            if (self.stopping.is_set() or entry is None or entry.disposing or entry.stop_reason
                    or self._grace_expired() or time.monotonic() >= entry.deadline):
                self._count("attachment_denied")
                raise FrameError("unknown or retired session")
            if entry.session is None:
                if time.monotonic() >= entry.expires_at:
                    del self._entries[token]
                    self._grants_expired += 1
                    raise FrameError("unused session grant expired")
                if not ((operation in ("O", "o") and (epoch, pos, ack) == (1, 0, 0))
                        or (operation == "I" and (epoch, pos, ack) == (2, 0, 0))):
                    self._count("bad_initial", entry.owner_hash)
                    raise FrameError("session must start with its initial attachment")
                # The state owns only a wake socket pair here. Connecting to the
                # origin happens later, under that session's independent lock.
                state = SessionExit(entry.origin_port, self.tempdir, token, ttl=self.ttl,
                                    allow_initial_recovery=True,
                                    reply_coalesce_seconds=self.reply_coalesce_seconds,
                                    fit_tls_record=self.fit_tls_record, bulk_download=self.bulk_download,
                                    bulk_read_bytes=self.bulk_read_bytes)
                state.start_state()
                entry.session = state
                self._created += 1
            if entry.session._terminal is not None or len(entry.channels) >= MAX_CHANNELS:
                self._count("session_unavailable", entry.owner_hash)
                raise FrameError("session closed or at channel capacity")
            entry.channels.add(channel)
            self._bound[channel] = entry
            return entry.session

    def _release(self, channel):
        with self._lock:
            entry = self._bound.pop(channel, None)
            if entry is None:
                return
            entry.channels.discard(channel)
            state = entry.session
            terminal = entry.stop_reason is not None or state._terminal is not None or self.stopping.is_set()
            unopened = state._epoch == 0 and not terminal
        if terminal or unopened:
            self._retire(entry, expected_state=state, preserve_grant=unopened)

    def _retire(self, entry, *, expected_state=None, preserve_grant=False):
        with self._lock:
            if self._entries.get(entry.token) is not entry or entry.disposing:
                return
            if expected_state is not None and entry.session is not expected_state:
                return
            state = entry.session
            if state is None:
                del self._entries[entry.token]
                return
            preserve_grant = preserve_grant and not entry.stop_reason
            origin = state._origin if entry.stop_reason else None
            if entry.channels:
                if preserve_grant:
                    return  # Another initial attachment is already using the state.
                channels = tuple(entry.channels)
            else:
                channels = ()
                entry.disposing = True
        # Interrupt handlers without holding the pool lock or waiting for a session lock.
        # An in-flight origin connect is also cleaned up by the releasing handler.
        sockets = channels if origin is None else (*channels, origin)
        for channel in sockets:
            try:
                socket.socket.shutdown(channel, socket.SHUT_RDWR)
            except OSError:
                pass
        if channels:
            return
        # Keep the grant's capacity slot reserved until all state resources are
        # closed, including when new sessions are issued concurrently.
        reason = state._terminal or ("unopened" if preserve_grant else "shutdown")
        state.close_state()
        with self._lock:
            if entry.stop_reason:
                reason = entry.stop_reason
            self._closed += 1
            self._terminal_counts[reason] = self._terminal_counts.get(reason, 0) + 1
            self._count("close_" + reason, entry.owner_hash)
            if state._up:
                self._count("up_bytes", entry.owner_hash, state._up)
            if state._down:
                self._count("down_acked", entry.owner_hash, state._down)
            if preserve_grant and not entry.stop_reason and not self.stopping.is_set():
                entry.session = None
                entry.disposing = False
            else:
                del self._entries[entry.token]

    def _sweep(self):
        with self._lock:
            entries = tuple(self._entries.values())
            if self._grace_expired():
                self._allowed_key_hashes = frozenset()
                self._busy_until = None
                self._count("registry_timeout")
                for entry in entries:
                    self._stop_locked(entry, "registry_timeout")
        for entry in entries:
            with self._lock:
                if self._entries.get(entry.token) is not entry or entry.disposing:
                    continue
                state = entry.session
                if time.monotonic() >= entry.deadline:
                    self._stop_locked(entry, "max_age")
                forced = entry.stop_reason is not None
                if state is None and not forced:
                    if time.monotonic() >= entry.expires_at:
                        del self._entries[entry.token]
                        self._grants_expired += 1
                    continue
                # The strong reference keeps the object available for this check.
                # Retirement must still verify this state is the current generation.
            if forced:
                self._retire(entry)
                continue
            if not state.lock.acquire(blocking=False):
                continue
            try:
                state.expire()
                terminal = state._terminal is not None
            finally:
                state.lock.release()
            if terminal:
                self._retire(entry, expected_state=state)

    def session_snapshot(self, token):
        with self._lock:
            entry = self._entries.get(token)
            state = entry.session if entry is not None else None
        return state.snapshot() if state is not None else None

    def snapshot(self):
        with self._lock:
            entries = tuple(self._entries.values())
            states = [(entry.token, entry.session) for entry in entries if entry.session is not None]
            result = {
                "fit_tls_record": self.fit_tls_record,
                "issued_sessions": len(entries), "active_sessions": len(states),
                "max_sessions": self.max_sessions, "max_channels": self.max_channels,
                "max_per_profile": self.max_per_profile, "max_session_age": self.max_session_age,
                "profile_slots": dict(Counter(profile_tag(entry.owner_hash) for entry in entries
                                              if entry.owner_hash is not None)),
                "event_counts": dict(self._totals),
                "sessions_created": self._created, "sessions_closed": self._closed,
                "grants_expired": self._grants_expired, "terminal_counts": dict(self._terminal_counts),
            }
        sessions = {}
        for token, state in states:
            sessions[hashlib.sha256(token).hexdigest()[:16]] = state.snapshot()
        with self._listener.channels_lock:
            result["channels"] = len(self._listener.channels)
        result["sessions"] = sessions
        result["pending_bytes"] = sum(state["down_pending_bytes"] for state in sessions.values())
        return result
