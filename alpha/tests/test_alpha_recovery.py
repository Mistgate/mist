"""Regression coverage for issue #4 against real TLS application and origin sockets."""

from contextlib import ExitStack
from pathlib import Path
import secrets
import select
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from lab.certs import make_cert
from lab.session_client import SessionClient, _tls_context
from lab.session_exit import SessionExit
from lab.session_wire import GRANT_ALPN, MAX_DATA, STREAM_ALPN, recv_msg, send_msg
from lab.shared_exit import SharedExit
from mist_client import _PathHealth, _request_grant
from mist_config import ClientProfile


HOST = "127.0.0.1"


class AlphaRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.directory = Path(tmp.name)
        make_cert(cls.directory)
        cls.stream = _tls_context(cls.directory, [STREAM_ALPN])
        cls.grant = _tls_context(cls.directory, [GRANT_ALPN])

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.listener = self.stack.enter_context(socket.create_server((HOST, 0)))
        self.listener.settimeout(3)
        self.key = secrets.token_bytes(32)
        self.port = self.listener.getsockname()[1]
        self.shared = self.stack.enter_context(SharedExit(self.directory, origin_port=self.port, access_key=self.key))
        self.ports = self.shared.port, self.shared.port
        config = ClientProfile(self.directory, 0, self.key, *self.ports)
        self.token, path = _request_grant(config, self.grant)
        self.assertEqual(path, "A")

    def connect(self, port):
        return self.stack.enter_context(socket.create_connection((HOST, port), 3))

    def channel(self, port=None):
        raw = self.connect(port or self.shared.port)
        return self.stack.enter_context(self.stream.wrap_socket(raw, server_hostname="localhost"))

    def accept(self):
        peer = self.stack.enter_context(self.listener.accept()[0])
        peer.settimeout(3)
        return peer

    def rejected(self, frame, port=None):
        with self.channel(port) as channel:
            send_msg(channel, *frame)
            with self.assertRaises((ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError)):
                recv_msg(channel)

    def transfer_after_grant(self):
        client = self.stack.enter_context(SessionClient(self.ports, self.directory, self.token))
        app = self.connect(client.port)
        app.sendall(b"request")
        app.shutdown(socket.SHUT_WR)
        service = self.accept()
        with service.makefile("rb") as reader:
            self.assertEqual(reader.read(), b"request")
        service.sendall(b"response")
        service.shutdown(socket.SHUT_WR)
        with app.makefile("rb") as reader:
            self.assertEqual(reader.read(), b"response")
        self.assertEqual(client.snapshot()["epoch"], 2)
        self.assertEqual(client.snapshot()["failover_attempts"], 1)
        self.assertEqual(client.snapshot()["resume_attempts"], 0)
        self.assertEqual(self.shared.snapshot()["sessions_created"], 1)
        self.assertFalse(select.select([self.listener], [], [], 0)[0])
        seen = [ev["epoch"] for ev in client.snapshot()["events"] if ev["event"] == "attempt"]
        self.assertEqual(seen, [1, 2])

    def test_loss_before_open_does_not_request_a_second_grant(self):
        def cut_before_open(channel, op, *args):
            if op == "o":
                socket.socket.shutdown(channel, socket.SHUT_RDWR)
                raise ConnectionResetError("A died before OPEN")
            send_msg(channel, op, *args)

        with patch("lab.session_client.send_msg", side_effect=cut_before_open):
            self.transfer_after_grant()

    def test_loss_of_open_reply_preserves_the_committed_service_socket(self):
        original = SessionExit._send_attach_reply
        committed = []

        def lost_reply(state, channel, epoch):
            committed.append(state._origin)
            if epoch == 1:
                socket.socket.shutdown(channel, socket.SHUT_RDWR)
                raise ConnectionResetError("A lost the initial K")
            return original(state, channel, epoch)

        with patch.object(SessionExit, "_send_attach_reply", lost_reply):
            self.transfer_after_grant()
        self.assertEqual(len(committed), 2)
        self.assertIs(committed[0], committed[1])

    def test_initial_recovery_fences_late_open_and_cannot_replay_or_advance(self):
        for epoch, pos, ack in [(1, 0, 0), (3, 0, 0), (2, 1, 0), (2, 0, 1)]:
            self.rejected(("I", epoch, pos, ack, self.token))
        self.assertFalse(select.select([self.listener], [], [], 0)[0])
        active = self.channel()
        send_msg(active, "I", 2, 0, 0, self.token)
        self.assertEqual(recv_msg(active), ("K", 2, 0, 0, b""))
        peer = self.accept()
        for op, epoch in [("o", 1), ("I", 2), ("R", 3)]:
            self.rejected((op, epoch, 0, 0, self.token))
        send_msg(active, "D", 2, 0, 0, b"one")
        self.assertEqual(recv_msg(active), ("D", 2, 0, 3, b""))
        with peer.makefile("rb") as reader:
            self.assertEqual(reader.read(3), b"one")
        self.assertFalse(select.select([self.listener], [], [], 0)[0])

    def test_initial_recovery_cannot_take_over_confirmed_or_unprovisioned_state(self):
        owner = self.channel()
        send_msg(owner, "o", 1, 0, 0, self.token)
        self.assertEqual(recv_msg(owner), ("K", 1, 0, 0, b""))
        self.accept()
        send_msg(owner, "D", 1, 0, 0)
        self.assertEqual(recv_msg(owner), ("D", 1, 0, 0, b""))
        self.rejected(("I", 2, 0, 0, self.token))
        self.assertEqual(self.shared.session_snapshot(self.token)["attachments"], [1])
        with SessionExit(self.port, self.directory, self.token) as other:
            self.rejected(("I", 2, 0, 0, self.token), other.port)
        self.assertFalse(select.select([self.listener], [], [], 0)[0])

    def test_application_reset_releases_the_grant_and_service_before_ttl(self):
        client = self.stack.enter_context(SessionClient(self.ports, self.directory, self.token))
        app = self.connect(client.port)
        app.sendall(b"x")
        service = self.accept()
        self.assertEqual(service.recv(1), b"x")
        service.sendall(b"y")
        self.assertEqual(app.recv(1), b"y")
        # WinSock uses two unsigned shorts, POSIX uses two ints.
        linger = struct.pack("HH" if sys.platform == "win32" else "ii", 1, 0)
        app.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        app.close()
        self.assertEqual(service.recv(1), b"")
        deadline = time.monotonic() + 3
        while self.shared.snapshot()["issued_sessions"] and time.monotonic() < deadline:
            time.sleep(.005)
        snapshot = self.shared.snapshot()
        self.assertEqual(snapshot["issued_sessions"], 0)
        self.assertEqual(snapshot["terminal_counts"], {"client_close": 1})
        self.assertEqual(client.snapshot()["failover_attempts"], 0)

    def test_blocked_data_reply_cannot_hold_up_takeover(self):
        owner = self.channel()
        send_msg(owner, "o", 1, 0, 0, self.token)
        self.assertEqual(recv_msg(owner)[0], "K")
        peer = self.accept()
        blocked, release = threading.Event(), threading.Event()

        def hold(channel, op, epoch, *args):
            if op == "D" and epoch == 1:
                blocked.set()
                release.wait(5)
            send_msg(channel, op, epoch, *args)

        with patch("lab.session_exit.send_msg", side_effect=hold):
            try:
                send_msg(owner, "D", 1, 0, 0, b"x")
                self.assertTrue(blocked.wait(2))
                standby = self.channel()
                send_msg(standby, "R", 2, 0, 0, self.token)
                self.assertEqual(recv_msg(standby), ("K", 2, 0, 1, b""))
                send_msg(standby, "D", 2, 0, 0, b"xy")
                self.assertEqual(recv_msg(standby), ("D", 2, 0, 2, b""))
                with peer.makefile("rb") as reader:
                    self.assertEqual(reader.read(2), b"xy")
            finally:
                release.set()

    def test_one_way_download_provides_steady_rtt_samples(self):
        client = self.stack.enter_context(SessionClient(self.ports, self.directory, self.token))
        app = self.connect(client.port)
        service = self.accept()
        payload = b"x" * (5 * MAX_DATA)
        service.sendall(payload)
        with app.makefile("rb") as reader:
            self.assertEqual(reader.read(len(payload)), payload)
        self.assertGreaterEqual(client.snapshot()["rtt_samples"], 5)
        self.assertIsNotNone(client.snapshot()["suspect_seconds"])

    def test_slow_prepared_path_is_preserved_when_probe_would_time_out(self):
        client = SessionClient(self.ports, self.directory, self.token)
        client._control = standby = Mock()
        client._auth_rtt = .205
        for _ in range(16):
            client._sample(.2)
        with (patch("lab.session_client._readable", return_value=False) as read,
              patch.object(client, "_query_marker") as query,
              patch.object(client, "_send_marker") as send):
            client._check_stall(Mock(), 1, time.monotonic() + .6)
            read.assert_called_once()
            query.assert_not_called()
            send.assert_not_called()
        self.assertIs(client._control, standby)

    def test_open_budget_and_cold_resume_allow_two_long_round_trips(self):
        client = SessionClient(self.ports, self.directory, self.token)
        now = [0.0]
        epoch = 0

        def connect(port, deadline):
            nonlocal epoch
            epoch += 1
            self.assertGreaterEqual(deadline - now[0], .6)
            now[0] += .32
            channel = Mock()
            channel.selected_alpn_protocol.return_value = STREAM_ALPN
            return channel

        def reply(channel):
            self.assertGreaterEqual(channel.settimeout.call_args.args[0], .32)
            now[0] += .32
            return "K", epoch, 0, 0, b""

        with (patch("lab.session_client.time.monotonic", side_effect=lambda: now[0]),
              patch.object(client, "_connect_tls", side_effect=connect),
              patch("lab.session_client.send_msg"), patch("lab.session_client.recv_msg", side_effect=reply)):
            for n in (1, 2):
                live = client._attach(self.shared.port, n)
                self.assertEqual(live.settimeout.call_args.args[0], .6)
        self.assertEqual(client.snapshot()["epoch"], 2)

    def test_failed_grant_prioritizes_live_path_for_future_sessions_of_one_profile(self):
        health = _PathHealth()
        paths = ("A", "B")
        with socket.socket() as down:
            down.bind((HOST, 0))
            config = ClientProfile(self.directory, 0, self.key, down.getsockname()[1], self.shared.port)
            _, path = _request_grant(config, self.grant, paths, health=health)
        self.assertEqual(path, "B")
        self.assertEqual(health.order(paths), ("B", "A"))
        self.assertEqual(health.order(("A",)), ("A",))
        self.assertEqual(_PathHealth().order(paths), paths)
        with patch("mist_client.time.monotonic", return_value=time.monotonic() + 30):
            self.assertEqual(health.order(paths), paths)
