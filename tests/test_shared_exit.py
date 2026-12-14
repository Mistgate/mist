"""Shared-listener isolation, authorization and resource limits on real TLS sockets."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, redirect_stderr
import gc
import hashlib
import io
from pathlib import Path
import secrets
import select
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import weakref

from lab.certs import make_cert
from lab.session_client import SessionClient
from lab.session_exit import SessionExit
from lab.session_wire import GRANT_ALPN, STREAM_ALPN, STREAM_CONTROL_ALPN, read_grant_secret, recv_msg, send_msg
from lab.shared_exit import SharedExit, profile_tag
from mist_exit import _reload_registry, _report
from mist_registry import initialize, revoke


HOST = "127.0.0.1"


class SharedExitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = directory.name
        cert, _ = make_cert(cls.directory)
        cls.tls = ssl.create_default_context(cafile=str(cert))
        cls.tls.set_alpn_protocols([STREAM_ALPN])
        cls.control_tls = ssl.create_default_context(cafile=str(cert))
        cls.control_tls.set_alpn_protocols([STREAM_CONTROL_ALPN])
        cls.grant_tls = ssl.create_default_context(cafile=str(cert))
        cls.grant_tls.set_alpn_protocols([GRANT_ALPN])

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

    def listener(self):
        listener = self.stack.enter_context(socket.create_server((HOST, 0)))
        listener.settimeout(3)
        return listener

    def shared(self, **options):
        return self.stack.enter_context(SharedExit(self.directory, **options))

    def channel(self, shared, *, control=False):
        raw = self.stack.enter_context(socket.create_connection((HOST, shared.port), 3))
        context = self.control_tls if control else self.tls
        return self.stack.enter_context(context.wrap_socket(raw, server_hostname="localhost"))

    def wait_for(self, predicate, message, timeout=3):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = predicate()
            if result:
                return result
            time.sleep(0.005)
        self.fail(message)

    def rejected(self, channel, *frame):
        def attempt():
            with channel:
                send_msg(channel, *frame)
                return recv_msg(channel)

        # Model a rejected peer independently of the neighboring live TLS client.
        with ThreadPoolExecutor(1) as peer:
            with self.assertRaises((ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError)):
                peer.submit(attempt).result(timeout=4)

    def open(self, shared, token, listener):
        channel = self.channel(shared)
        send_msg(channel, "O", 1, 0, 0, token)
        self.assertEqual(recv_msg(channel), ("K", 1, 0, 0, b""))
        origin = self.stack.enter_context(listener.accept()[0])
        origin.settimeout(3)
        return channel, origin

    def data(self, channel, origin, payload, offset=0):
        send_msg(channel, "D", 1, offset, 0, payload)
        self.assertEqual(recv_msg(channel), ("D", 1, 0, offset + len(payload), b""))
        with origin.makefile("rb") as reader:
            self.assertEqual(reader.read(len(payload)), payload)

    def profile_grant(self, shared, key):
        with socket.create_connection((HOST, shared.port), 3) as raw:
            with self.grant_tls.wrap_socket(raw, server_hostname="localhost") as channel:
                self.assertEqual(channel.selected_alpn_protocol(), GRANT_ALPN)
                channel.sendall(key)
                return read_grant_secret(channel, time.monotonic() + 3)

    def test_profile_quota_reserves_capacity_for_others_and_logs_only_safe_labels(self):
        origin = self.listener()
        first, other, invalid = (secrets.token_bytes(32) for _ in range(3))
        hashes = frozenset(hashlib.sha256(key).digest() for key in (first, other))
        label = profile_tag(hashlib.sha256(first).digest())
        shared = self.shared(origin_port=origin.getsockname()[1], allowed_key_hashes=hashes,
                             max_sessions=3, max_per_profile=2)
        active, unused = (self.profile_grant(shared, first) for _ in range(2))
        channel, peer = self.open(shared, active, origin)
        self.data(channel, peer, b"secret")
        for key in (first, invalid):
            with self.assertRaises(ConnectionError):
                self.profile_grant(shared, key)
        self.assertEqual(shared.snapshot()["profile_slots"], {label: 2})
        second, second_peer = self.open(shared, self.profile_grant(shared, other), origin)
        send_msg(channel, "C", 1, 6, 0)
        self.assertEqual(recv_msg(channel), ("C", 1, 0, 6, b""))
        self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 2, "quota did not recover")
        self.assertNotEqual(self.profile_grant(shared, first), unused)
        self.data(second, second_peer, b"neighbor")
        log = io.StringIO()
        with redirect_stderr(log):
            _report(shared)
        text = log.getvalue()
        self.assertIn(f"profile={label} event=profile_limit count=1", text)
        self.assertIn(f"profile={label} event=up_bytes count=6", text)
        self.assertIn("profile=- event=grant_denied count=1", text)
        for secret in (first, other, invalid, active, unused, *hashes):
            self.assertNotIn(secret.hex(), text)
        self.assertNotIn("secret", text)
        self.assertNotIn(profile_tag(hashlib.sha256(invalid).digest()), text)
        self.assertEqual(shared.drain_events(), {})
        self.assertEqual(shared.snapshot()["event_counts"]["profile_limit"], 1)

    def test_concurrent_grants_are_counted_atomically_against_profile_limit(self):
        first, other = (secrets.token_bytes(32) for _ in range(2))
        origin_port = self.listener().getsockname()[1]
        shared = self.shared(origin_port=origin_port, allowed_key_hashes=frozenset((first, other)),
                             max_sessions=8, max_per_profile=2)
        barrier = threading.Barrier(8)

        def reserve(_):
            barrier.wait(timeout=3)
            try:
                return shared.issue(origin_port, owner_hash=first)
            except RuntimeError:
                return None

        with ThreadPoolExecutor(8) as pool:
            grants = list(pool.map(reserve, range(8)))
        self.assertEqual(sum(bool(g) for g in grants), 2)
        self.assertEqual(shared.snapshot()["event_counts"]["profile_limit"], 6)
        self.assertEqual(len(shared.issue(origin_port, owner_hash=other)), 32)

    def test_absolute_age_wins_over_heartbeat_and_releases_the_profile_slot(self):
        key = secrets.token_bytes(32)
        digest = hashlib.sha256(key).digest()
        origin = self.listener()
        shared = self.shared(origin_port=origin.getsockname()[1], allowed_key_hashes=frozenset((digest,)),
                             max_per_profile=1, ttl=10, max_session_age=0.4)
        token = self.profile_grant(shared, key)
        channel, peer = self.open(shared, token, origin)
        send_msg(channel, "D", 1, 0, 0)
        self.assertEqual(recv_msg(channel), ("D", 1, 0, 0, b""))
        time.sleep(0.1)
        send_msg(channel, "D", 1, 0, 0)
        self.assertEqual(recv_msg(channel), ("D", 1, 0, 0, b""))
        self.assertEqual(peer.recv(1), b"")
        self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 0, "max age retained quota")
        self.assertEqual(shared.snapshot()["terminal_counts"], {"max_age": 1})
        self.assertNotEqual(self.profile_grant(shared, key), token)

    def test_exclusive_registry_lock_freezes_grants_and_only_preserves_established_sessions(self):
        path = Path(self.directory) / "contention.sqlite3"
        origin, key = self.listener(), secrets.token_bytes(32)
        digest = hashlib.sha256(key).digest()
        initialize(path, "example", key)
        shared = self.shared(origin_port=origin.getsockname()[1], allowed_key_hashes=frozenset())
        self.assertTrue(_reload_registry(shared, path, True))
        active, unused = (self.profile_grant(shared, key) for _ in range(2))
        owner, peer = self.open(shared, active, origin)
        with redirect_stderr(io.StringIO()), closing(sqlite3.connect(path)) as db:
            db.execute("BEGIN EXCLUSIVE")
            self.assertFalse(_reload_registry(shared, path, True))
            self.assertFalse(shared.key_enabled(digest))
            self.assertEqual(shared.allowed_keys(), {digest})
            self.assertEqual(shared.snapshot()["issued_sessions"], 1)
            with self.assertRaises(ConnectionError):
                self.profile_grant(shared, key)
            self.data(owner, peer, b"active")
            db.rollback()
            self.assertTrue(_reload_registry(shared, path, False))
            self.assertTrue(shared.key_enabled(digest))
            self.rejected(self.channel(shared), "O", 1, 0, 0, unused)
            self.data(owner, peer, b"still active", 6)
            self.assertEqual(len(self.profile_grant(shared, key)), 32)
            shared.registry_busy()
            revoke(path, "example")
            self.assertTrue(_reload_registry(shared, path, False))
            self.assertFalse(shared.key_enabled(digest))
            self.assertEqual(shared.allowed_keys(), frozenset())
            self.assertEqual(peer.recv(1), b"")
            self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 0, "revocation did not retire")
            self.assertEqual(shared.snapshot()["terminal_counts"], {"revoked": 1})

    def test_registry_busy_cannot_extend_grace_without_a_successful_read(self):
        key = secrets.token_bytes(32)
        digest = hashlib.sha256(key).digest()
        origin = self.listener()
        shared = self.shared(origin_port=origin.getsockname()[1], allowed_key_hashes=frozenset((digest,)))
        token = self.profile_grant(shared, key)
        owner, peer = self.open(shared, token, origin)
        with patch("lab.shared_exit.REGISTRY_GRACE", 0.25):
            shared.registry_busy()
        shared.registry_busy()
        self.assertFalse(shared.key_enabled(digest))
        # The origin must be cut within the original deadline. A TLS read
        # already blocked in a handler may take another socket timeout to exit.
        peer.settimeout(0.9)
        self.assertEqual(peer.recv(1), b"")
        owner.close()
        self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 0, "expired sessions retained")
        self.assertEqual(shared.snapshot()["terminal_counts"], {"registry_timeout": 1})
        self.assertFalse(shared.key_enabled(digest))
        shared.replace_allowed_keys(frozenset((digest,)))
        self.assertNotEqual(self.profile_grant(shared, key), token)
        self.rejected(self.channel(shared), "R", 2, 0, 0, token)

    def test_invalid_quota_and_age_rejected(self):
        for value in (0, -1, True, 1.5, 65):
            with self.subTest(max_per_profile=value), self.assertRaises(ValueError):
                SharedExit(self.directory, max_per_profile=value)
        for value in (0, -1, True, float("inf"), float("nan")):
            with self.subTest(max_session_age=value), self.assertRaises(ValueError):
                SharedExit(self.directory, max_session_age=value)

    def test_revoke_invalidates_active_standby_and_unused_grants_of_only_one_profile(self):
        origin = self.listener()
        first, other = secrets.token_bytes(32), secrets.token_bytes(32)
        other_hash = hashlib.sha256(other).digest()
        hashes = frozenset((hashlib.sha256(first).digest(), other_hash))
        shared = self.shared(origin_port=origin.getsockname()[1], allowed_key_hashes=hashes)
        active, unused = (self.profile_grant(shared, first) for _ in range(2))
        owner, peer = self.open(shared, active, origin)
        neighbor, neighbor_peer = self.open(shared, self.profile_grant(shared, other), origin)
        standby = self.channel(shared, control=True)
        send_msg(standby, "H", 1, 0, 0, active)
        self.assertEqual(recv_msg(standby), ("J", 1, 0, 0, b""))

        with socket.create_connection((HOST, shared.port), 3) as raw:
            with self.grant_tls.wrap_socket(raw, server_hostname="localhost") as incomplete:
                incomplete.sendall(first[:-1])
                shared.replace_allowed_keys(frozenset((other_hash,)))
                incomplete.sendall(first[-1:])
                self.assertEqual(incomplete.recv(1), b"")
        self.assertEqual(peer.recv(1), b"")
        self.rejected(owner, "D", 1, 0, 0, b"revoked")
        self.rejected(standby, "Q", 1, 0, 0, active)
        self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 1, "revoked slots retained")
        self.assertEqual(shared.snapshot()["terminal_counts"].get("revoked"), 1)
        self.data(neighbor, neighbor_peer, b"neighbor")
        self.assertEqual(len(self.profile_grant(shared, other)), 32)
        with self.assertRaises(ConnectionError):
            self.profile_grant(shared, first)
        shared.replace_allowed_keys(hashes)
        for token in (active, unused):
            self.rejected(self.channel(shared), "O", 1, 0, 0, token)
            self.rejected(self.channel(shared), "R", 2, 0, 0, token)
        self.assertFalse(select.select([origin], [], [], 0)[0])
        fresh, fresh_peer = self.open(shared, self.profile_grant(shared, first), origin)
        self.data(fresh, fresh_peer, b"new grant")

    def test_revoke_during_initial_acquire_or_failed_open_cleanup_cannot_restore_token(self):
        origin = self.listener()
        key = secrets.token_bytes(32)
        hashes = frozenset((hashlib.sha256(key).digest(),))
        shared = self.shared(origin_port=origin.getsockname()[1], allowed_key_hashes=hashes)
        for phase in ("acquired", "disposing"):
            with self.subTest(phase=phase), ExitStack() as gates:
                token = self.profile_grant(shared, key)
                paused, resume = threading.Event(), threading.Event()

                def hold():
                    paused.set()
                    if not resume.wait(3):
                        raise AssertionError("test did not resume the handler")

                if phase == "acquired":
                    acquire = shared._listener.acquire_session

                    def pause_acquire(channel, frame):
                        state = acquire(channel, frame)
                        hold()
                        return state

                    gates.enter_context(patch.object(shared._listener, "acquire_session", pause_acquire))
                else:
                    close = SessionExit.close_state

                    def pause_close(state):
                        hold()
                        close(state)

                    gates.enter_context(patch.object(SessionExit, "close_state", pause_close))
                gates.callback(resume.set)
                # An O over the standby protocol fails after lookup and normally preserves its grant.
                channel = self.channel(shared, control=phase == "disposing")
                send_msg(channel, "O", 1, 0, 0, token)
                self.assertTrue(paused.wait(3))
                shared.replace_allowed_keys(frozenset())
                shared.replace_allowed_keys(hashes)
                resume.set()
                self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 0, "old grant reclaimed as valid")
            self.rejected(self.channel(shared), "O", 1, 0, 0, token)
            self.assertFalse(select.select([origin], [], [], 0)[0])

    def test_capacity_retry_rechecks_the_profile_after_revocation(self):
        origin = self.listener()
        key = secrets.token_bytes(32)
        shared = self.shared(max_sessions=1, origin_port=origin.getsockname()[1],
                             allowed_key_hashes=frozenset((hashlib.sha256(key).digest(),)))
        self.profile_grant(shared, key)
        sweep = shared._sweep
        paused, resume = threading.Event(), threading.Event()

        def pause_grant_sweep():
            if threading.current_thread() is not shared._thread:
                paused.set()
                if not resume.wait(3):
                    raise AssertionError("test did not resume grant issuance")
            sweep()

        with patch.object(shared, "_sweep", pause_grant_sweep), ThreadPoolExecutor(1) as workers:
            request = workers.submit(self.profile_grant, shared, key)
            try:
                self.assertTrue(paused.wait(3))
                shared.replace_allowed_keys(frozenset())
            finally:
                resume.set()
            with self.assertRaises(ConnectionError):
                request.result(timeout=3)
        self.assertEqual(shared.snapshot()["issued_sessions"], 0)

    def test_real_clients_keep_independent_origins_and_payloads(self):
        shared = self.shared(max_sessions=2)
        origins = [self.listener(), self.listener()]
        tokens = [shared.issue(origin.getsockname()[1]) for origin in origins]
        clients = [self.stack.enter_context(SessionClient((shared.port, shared.port), self.directory, token))
                   for token in tokens]
        apps = [self.stack.enter_context(socket.create_connection((HOST, client.port), 3)) for client in clients]
        peers = [self.stack.enter_context(origin.accept()[0]) for origin in origins]
        for peer in peers:
            peer.settimeout(3)
        for app, peer, payload in zip(apps, peers, (b"first-request", b"second-request")):
            app.sendall(payload)
            app.shutdown(socket.SHUT_WR)
            with peer.makefile("rb") as reader:
                self.assertEqual(reader.read(), payload)
        # Complete the second origin first while the first session remains live.
        peers[1].sendall(b"second-response")
        peers[1].shutdown(socket.SHUT_WR)
        with apps[1].makefile("rb") as reader:
            self.assertEqual(reader.read(), b"second-response")
        self.assertIsNone(clients[0].snapshot()["error"])
        peers[0].sendall(b"first-response")
        peers[0].shutdown(socket.SHUT_WR)
        with apps[0].makefile("rb") as reader:
            self.assertEqual(reader.read(), b"first-response")
        self.wait_for(lambda: shared.snapshot()["active_sessions"] == 0, "completed sessions retained")
        for origin in origins:
            self.assertFalse(select.select([origin], [], [], 0)[0], "origin was dialed twice")
        self.assertEqual(shared.snapshot()["sessions_created"], 2)

    def test_unknown_or_unopened_tokens_cannot_dial_and_invalid_open_preserves_grant(self):
        shared, origin = self.shared(), self.listener()
        token = shared.issue(origin.getsockname()[1])
        unknown = bytes([token[0] ^ 1]) + token[1:]
        self.rejected(self.channel(shared), "O", 1, 0, 0, unknown)
        for op in ("R", "Q"):
            self.rejected(self.channel(shared), op, 2 if op == "R" else 1, 0, 0, token)
        self.rejected(self.channel(shared, control=True), "H", 1, 0, 0, token)
        self.rejected(self.channel(shared), "O", 1, 1, 0, token)
        self.assertFalse(select.select([origin], [], [], 0)[0])
        self.assertIsNone(shared.session_snapshot(token))
        a, peer = self.open(shared, token, origin)
        self.data(a, peer, b"valid after rejection")

    def test_bound_standby_cannot_switch_to_another_sessions_token(self):
        shared = self.shared()
        first, second = self.listener(), self.listener()
        one, two = shared.issue(first.getsockname()[1]), shared.issue(second.getsockname()[1])
        a, first_peer = self.open(shared, one, first)
        other, second_peer = self.open(shared, two, second)
        standby = self.channel(shared, control=True)
        send_msg(standby, "H", 1, 0, 0, one)
        self.assertEqual(recv_msg(standby), ("J", 1, 0, 0, b""))
        self.rejected(standby, "T", 2, 0, 0, two + bytes(16) + b"\x01")
        self.data(a, first_peer, b"only-first")
        self.data(other, second_peer, b"only-second")
        for token in (one, two):
            self.assertEqual(shared.session_snapshot(token)["attachments"], [1])

    def test_simultaneous_open_of_one_token_creates_one_origin(self):
        shared, origin = self.shared(), self.listener()
        token = shared.issue(origin.getsockname()[1])
        channels = [self.channel(shared), self.channel(shared)]
        barrier = threading.Barrier(2)

        def attach(channel):
            barrier.wait(3)
            try:
                send_msg(channel, "O", 1, 0, 0, token)
                return recv_msg(channel)
            except (ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(attach, channels))
        self.assertEqual(replies.count(("K", 1, 0, 0, b"")), 1)
        self.assertEqual(replies.count(None), 1)
        peer = self.stack.enter_context(origin.accept()[0])
        peer.settimeout(3)
        winner = channels[replies.index(("K", 1, 0, 0, b""))]
        self.data(winner, peer, b"single origin")
        self.assertFalse(select.select([origin], [], [], 0)[0])
        self.assertEqual(shared.snapshot()["sessions_created"], 1)

    def test_closed_grant_releases_capacity_and_cannot_be_reopened(self):
        shared, origin = self.shared(max_sessions=2), self.listener()
        token = shared.issue(origin.getsockname()[1])
        shared.issue(origin.getsockname()[1])
        with self.assertRaises(RuntimeError):
            shared.issue(origin.getsockname()[1])
        channel, peer = self.open(shared, token, origin)
        send_msg(channel, "C", 1, 0, 0)
        self.assertEqual(recv_msg(channel), ("C", 1, 0, 0, b""))
        self.assertEqual(peer.recv(1), b"")
        channel.close()
        self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 1, "closed grant retained quota")
        for op, epoch, body in (("O", 1, token), ("R", 2, token), ("T", 2, token + bytes(16) + b"\x02")):
            self.rejected(self.channel(shared), op, epoch, 0, 0, body)
        replacement = shared.issue(origin.getsockname()[1])
        self.assertNotEqual(replacement, token)
        fresh, fresh_peer = self.open(shared, replacement, origin)
        self.data(fresh, fresh_peer, b"new grant")

    def test_unused_grant_expires_and_capacity_is_reusable(self):
        shared, origin = self.shared(ttl=0.15, max_sessions=1), self.listener()
        old = shared.issue(origin.getsockname()[1])
        self.wait_for(lambda: shared.snapshot()["issued_sessions"] == 0, "unused grant never expired")
        self.rejected(self.channel(shared), "O", 1, 0, 0, old)
        self.assertFalse(select.select([origin], [], [], 0)[0])
        fresh = shared.issue(origin.getsockname()[1])
        self.assertNotEqual(fresh, old)
        channel, peer = self.open(shared, fresh, origin)
        self.data(channel, peer, b"new")

    def test_expiring_one_session_preserves_another_active_session(self):
        shared = self.shared(ttl=0.3)
        abandoned, healthy = self.listener(), self.listener()
        old, live = shared.issue(abandoned.getsockname()[1]), shared.issue(healthy.getsockname()[1])
        old_channel, old_peer = self.open(shared, old, abandoned)
        channel, peer = self.open(shared, live, healthy)
        offset = 0
        began = time.monotonic()
        while time.monotonic() - began < 0.7:
            self.data(channel, peer, b"x", offset)
            offset += 1
            time.sleep(0.04)
        self.assertEqual(old_peer.recv(1), b"")
        old_channel.close()
        self.wait_for(lambda: shared.session_snapshot(old) is None, "expired state was not retired")
        self.data(channel, peer, b"still live", offset)
        self.assertIsNone(shared.session_snapshot(live)["terminal_reason"])
        self.assertFalse(select.select([abandoned, healthy], [], [], 0)[0])

    def test_global_channel_cap_recovers_and_server_releases_without_cyclic_gc(self):
        gc_enabled = gc.isenabled()
        gc.disable()
        if gc_enabled:
            self.addCleanup(gc.enable)
        shared = self.shared(max_channels=2)
        first = self.stack.enter_context(socket.create_connection((HOST, shared.port), 3))
        second = self.stack.enter_context(socket.create_connection((HOST, shared.port), 3))
        self.wait_for(lambda: shared.snapshot()["channels"] == 2, "unauthed channels were not accounted")
        third = self.stack.enter_context(socket.create_connection((HOST, shared.port), 3))
        try:
            self.assertEqual(third.recv(1), b"")
        except ConnectionResetError:
            pass
        first.close()
        second.close()
        self.wait_for(lambda: shared.snapshot()["channels"] == 0, "closed channels retained quota")
        origin = self.listener()
        token = shared.issue(origin.getsockname()[1])
        channel, peer = self.open(shared, token, origin)
        self.data(channel, peer, b"recovered")
        retained = weakref.ref(shared)
        worker = shared._thread
        listener = shared._listener
        self.stack.close()
        self.assertFalse(worker.is_alive())
        self.assertLess(listener.socket.fileno(), 0)
        self.assertEqual(shared.snapshot()["terminal_counts"], {"shutdown": 1})
        del shared
        self.assertIsNone(retained(), "closed shared server retained by listener or session callbacks")

    def test_one_sessions_channel_limit_and_lock_do_not_block_another(self):
        shared = self.shared(max_channels=8)
        first_origin, second_origin = self.listener(), self.listener()
        token = shared.issue(first_origin.getsockname()[1])
        other_token = shared.issue(second_origin.getsockname()[1])
        owner, first_peer = self.open(shared, token, first_origin)
        with shared._lock:
            entry = shared._entries[token]
            state = entry.session

        def bound_count():
            with shared._lock:
                return len(entry.channels)

        # Hold one session at its state boundary. Three real status handlers
        # occupy its remaining channel slots while waiting for that lock.
        queries = []
        with state.lock:
            for expected in (2, 3, 4):
                channel = self.channel(shared)
                queries.append(channel)
                send_msg(channel, "Q", 1, 0, 0, token)
                self.wait_for(lambda: bound_count() == expected, "status handler did not bind")
            self.rejected(self.channel(shared), "Q", 1, 0, 0, token)
            other, second_peer = self.open(shared, other_token, second_origin)
            self.data(other, second_peer, b"independent session")
        for channel in queries:
            self.assertEqual(recv_msg(channel), ("S", 1, 0, 0, b""))
            channel.close()
        self.wait_for(lambda: bound_count() == 1, "status handlers retained their channel slots")
        self.data(owner, first_peer, b"first resumed")

    def test_stale_expiry_check_cannot_retire_a_reopened_grant(self):
        shared, origin = self.shared(), self.listener()
        token = shared.issue(origin.getsockname()[1])
        release_started, allow_release = threading.Event(), threading.Event()
        captured_old_state, continue_sweep = threading.Event(), threading.Event()
        release = shared._listener.release_session

        def hold_failed_release(channel, state):
            if state._epoch == 0:
                release_started.set()
                if not allow_release.wait(3):
                    raise AssertionError("test did not release rejected initial attachment")
            release(channel, state)

        self.stack.enter_context(patch.object(shared._listener, "release_session", hold_failed_release))
        self.stack.callback(allow_release.set)
        invalid = self.channel(shared, control=True)
        # O has a valid first-frame shape, but CONTROL_ALPN requires H. Its
        # unopened state can be reclaimed while the issued grant remains usable.
        send_msg(invalid, "O", 1, 0, 0, token)
        self.assertTrue(release_started.wait(3))
        with shared._lock:
            entry = shared._entries[token]
            old = entry.session
        old_lock = old.lock

        class GateLock:
            def acquire(self, blocking=True):
                if threading.current_thread().name == "mist-test-stale-sweep":
                    captured_old_state.set()
                    if not continue_sweep.wait(3):
                        raise AssertionError("test did not resume the captured expiry check")
                return old_lock.acquire(blocking=blocking)

            def release(self):
                old_lock.release()

            def __enter__(self):
                self.acquire()
                return self

            def __exit__(self, *exc):
                self.release()

        old.lock = GateLock()
        errors = []

        def sweep():
            try:
                shared._sweep()
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")

        worker = threading.Thread(target=sweep, name="mist-test-stale-sweep")
        self.stack.callback(worker.join, 3)
        self.stack.callback(continue_sweep.set)
        worker.start()
        self.assertTrue(captured_old_state.wait(3))
        allow_release.set()
        self.wait_for(lambda: shared.session_snapshot(token) is None, "unopened state was not reclaimed")
        fresh, peer = self.open(shared, token, origin)
        continue_sweep.set()
        worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.data(fresh, peer, b"survives old expiry check")
        self.assertIsNone(shared.session_snapshot(token)["terminal_reason"])
