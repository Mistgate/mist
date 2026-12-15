"""Exercise preparation, interruption and promotion of an authenticated standby."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import secrets
import select
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from lab.certs import make_cert
from lab.probe import Origin, Probe
from lab.session_client import SessionClient
from lab.session_exit import SessionExit
from lab.session_wire import recv_msg, send_msg


class StandbyClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.directory = temp.name
        make_cert(cls.directory)

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.token = secrets.token_bytes(32)

    def session(self):
        listener = self.stack.enter_context(socket.create_server(("127.0.0.1", 0)))
        listener.settimeout(2)
        self.exit = self.stack.enter_context(SessionExit(listener.getsockname()[1], self.directory, self.token))
        self.client = SessionClient((self.exit.port, self.exit.port), self.directory, self.token)
        self.client._start = time.monotonic()
        self.stack.callback(self.client._close_control)
        self.owner = self.stack.enter_context(self.client._attach(self.exit.port, 1))
        self.origin = self.stack.enter_context(listener.accept()[0])
        send_msg(self.owner, "D", 1, 0, 0)
        self.assertEqual(recv_msg(self.owner), ("D", 1, 0, 0, b""))

    def prepare(self):
        self.client._maybe_prepare()
        self.client._prep_worker.join(2)
        self.assertFalse(self.client._prep_worker.is_alive())
        return self.client.snapshot()["standby_control"]

    def test_prepared_channel_is_read_only_until_explicit_resume(self):
        self.session()
        self.assertTrue(self.prepare()["ready"])
        prepared = self.client._control
        for _ in range(2):
            self.assertEqual(self.client._query_marker(self.owner, 1, time.monotonic() + 1, 0), 0)
        self.assertEqual(self.exit.snapshot()["attachments"], [1])
        self.assertEqual(self.exit.snapshot()["up_bytes"], 0)
        query = self.client.snapshot()["events"][-1]
        self.assertEqual((query["source"], query["tcp_ms"], query["tls_ms"]), ("warm", None, None))
        self.assertIsNotNone(query["status_ms"])
        channel = self.stack.enter_context(self.client._attach(self.exit.port, 2))
        self.assertIs(channel, prepared)
        send_msg(channel, "D", 2, 0, 0, b"hello")
        self.assertEqual(recv_msg(channel), ("D", 2, 0, 5, b""))
        self.assertEqual(self.exit.snapshot()["attachments"], [1, 2])
        self.assertEqual(self.client.snapshot()["standby_control"]["warm_resumes"], 1)

    def test_interrupted_q_discards_its_late_reply_before_next_query(self):
        self.session()
        self.assertTrue(self.prepare()["ready"])
        first_control = self.client._control
        status_started, finish_status = threading.Event(), threading.Event()
        pool = self.stack.enter_context(ThreadPoolExecutor(max_workers=1))
        self.stack.callback(finish_status.set)

        def hold_first_status(channel, op, *args):
            if op == "S" and not status_started.is_set():
                status_started.set()
                finish_status.wait(2)
            send_msg(channel, op, *args)

        with patch("lab.session_exit.send_msg", side_effect=hold_first_status):
            pending = pool.submit(self.client._query_marker, self.owner, 1, time.monotonic() + 1, 0)
            self.assertTrue(status_started.wait(1))
            self.origin.sendall(b"a")
            self.assertIsNone(pending.result(timeout=1))
            self.assertIsNot(self.client._control, first_control)
            events = self.client.snapshot()["events"]
            self.assertEqual(next(e["result"] for e in reversed(events) if e["event"] == "standby_query"),
                             "owner_ready")
            self.assertEqual(recv_msg(self.owner), ("N", 1, 0, 0, b""))
            finish_status.set()
        self.client._marker = 7
        send_msg(self.owner, "P", 1, 7, 0)
        send_msg(self.owner, "D", 1, 0, 0)
        self.assertEqual(recv_msg(self.owner), ("D", 1, 0, 0, b"a"))
        self.assertEqual(self.client._query_marker(self.owner, 1, time.monotonic() + 1, 0), 7)
        counts = self.client.snapshot()["standby_control"]
        self.assertEqual((counts["warm_queries"] + counts["cold_queries"], counts["discarded"]), (2, 1))
        self.assertEqual(counts["prepare_attempts"], 2)

    def test_owner_ready_before_first_tls_write_preserves_exact_prepared_socket(self):
        self.session()
        self.assertTrue(self.prepare()["ready"])
        prepared = self.client._control
        self.origin.sendall(b"go")
        self.assertTrue(select.select([self.owner], [], [], 1)[0])
        self.assertIsNone(self.client._query_marker(self.owner, 1, time.monotonic() + 1, 0))
        self.assertIs(self.client._control, prepared)
        self.assertTrue(self.client.snapshot()["events"][-1]["kept_before_write"])
        self.assertEqual(self.client.snapshot()["standby_control"]["discarded"], 0)
        self.assertIs(self.stack.enter_context(self.client._attach(self.exit.port, 2)), prepared)

    def test_untrusted_prepare_cannot_interrupt_a_or_be_promoted_on_failover(self):
        self.session()
        self.client._control_tls = ssl.create_default_context()  # Omits the test exit's private CA.
        self.assertEqual(self.prepare()["disabled_reason"], "SSLCertVerificationError")
        self.client._maybe_prepare()
        for _ in range(4):
            self.client._sample(0.01)
        send_msg(self.owner, "D", 1, 0, 0, b"still on A")
        self.assertEqual(self.client._receive_reply(self.owner, 1), ("D", 1, 0, 10, b""))
        self.assertEqual(self.client.snapshot()["standby_queries"], 0)
        with patch.object(self.client, "_connect_tls") as dial, self.assertRaises(ssl.SSLCertVerificationError):
            self.client._attach(self.exit.port, 2)
        dial.assert_not_called()

    def test_unsupported_control_leaves_cold_query_available(self):
        self.session()
        self.client._control_tls.set_alpn_protocols(["lab-unsupported"])
        self.assertEqual(self.prepare()["unsupported"], 1)
        self.client._maybe_prepare()
        self.assertEqual(self.client.snapshot()["standby_control"]["prepare_attempts"], 1)
        self.assertEqual(self.client._query_marker(self.owner, 1, time.monotonic() + 1, 0), 0)
        query = self.client.snapshot()["events"][-1]
        self.assertEqual(query["source"], "cold")
        self.assertTrue(all(query[key] is not None for key in ("tcp_ms", "tls_ms", "status_ms", "total_ms")))

    def test_expired_idle_control_gets_a_fresh_status_within_same_deadline(self):
        self.session()
        self.assertTrue(self.prepare()["ready"])
        with self.exit.lock:
            socket.socket.shutdown(self.exit._control, socket.SHUT_RDWR)
        self.assertEqual(self.client._query_marker(self.owner, 1, time.monotonic() + 1, 0), 0)
        query = self.client.snapshot()["events"][-1]
        self.assertEqual((query["source"], query["result"]), ("warm_then_cold", "ok"))
        self.assertIsNotNone(query["warm_status_ms"])
        self.assertEqual(self.exit.snapshot()["attachments"], [1])

    def test_prepared_resume_with_missing_k_retries_on_a_fresh_carrier(self):
        self.session()
        self.assertTrue(self.prepare()["ready"])
        original = self.exit._send_attach_reply
        dropped = False

        def lose_one(channel, epoch):
            nonlocal dropped
            if not dropped:
                dropped = True
                raise ConnectionResetError("first K lost")
            return original(channel, epoch)

        with patch.object(self.exit, "_send_attach_reply", side_effect=lose_one):
            b = self.stack.enter_context(self.client._attach(self.exit.port, 2))
        send_msg(b, "D", 2, 0, 0, b"confirmed")
        self.assertEqual(recv_msg(b), ("D", 2, 0, 9, b""))
        events = self.client.snapshot()["events"]
        self.assertEqual([(e["attempt"], e["carrier"]) for e in events if e["event"] == "resume_attempt"],
                         [(1, "prepared"), (2, "fresh")])

    def test_ordinary_a_traffic_continues_while_b_handshake_is_silent(self):
        origin = self.stack.enter_context(Origin())
        target = self.stack.enter_context(SessionExit(origin.port, self.directory, self.token))
        backup = self.stack.enter_context(socket.create_server(("127.0.0.1", 0)))
        backup.settimeout(2)
        client = self.stack.enter_context(SessionClient((target.port, backup.getsockname()[1]),
                                                        self.directory, self.token, path_timeout=1))
        probe = self.stack.enter_context(Probe(client.port))
        silent = self.stack.enter_context(backup.accept()[0])
        silent.settimeout(1)
        self.assertTrue(silent.recv(4096))
        first = probe.exchange(0)
        self.assertEqual(probe.exchange(1), first)
        self.assertTrue(client._prep_worker.is_alive())
        self.assertEqual(client.snapshot()["standby_queries"], 0)
