"""Deterministic carrier delays for the client's failover decision."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import math
import secrets
import socket
import ssl
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from lab.certs import make_cert
from lab.session_client import SessionClient, _OwnerReady
from lab.session_exit import SessionExit
from lab.session_wire import FrameError, recv_msg, send_msg


class Paths:
    """A is delayed or silent; B reports which A markers reached the exit."""

    def __init__(self, reply=math.inf, marker_delay=math.inf, reverse_delay=math.inf):
        self.now = 0.0
        self.reply_at = reply
        self.first_byte_at = reply
        self.marker_delay = marker_delay
        self.marker = 0
        self.marker_at = math.inf
        self.reverse_delay = reverse_delay
        self.reverse_at = math.inf
        self.challenge = 0
        self.queries = 0
        self.query_delay = 0.005
        self.timeout = 0.6

    def settimeout(self, value):
        self.timeout = value

    def readable(self, channel, timeout):
        ready = min(self.first_byte_at, self.reverse_at)
        if self.now + timeout < ready:
            self.now += timeout
            return False
        self.now = max(self.now, ready)
        return True

    def send(self, channel, op, epoch, marker, ack):
        if (op, epoch, ack) != ("P", 1, 0):
            raise AssertionError("unexpected owner operation")
        self.marker = marker
        self.marker_at = self.now + self.marker_delay

    def query(self, channel, epoch, challenge, deadline):
        self.queries += 1
        ready = min(self.first_byte_at, self.reverse_at)
        if ready <= min(deadline, self.now + self.query_delay):
            self.now = max(self.now, ready)
            raise _OwnerReady()
        if self.now + self.query_delay > deadline:
            self.now = deadline
            raise TimeoutError("B is silent")
        self.now += self.query_delay
        if challenge:
            self.challenge = challenge
            self.reverse_at = self.now + self.reverse_delay
        seen = self.marker if self.marker_at <= self.now else 0
        return seen, 0

    def receive(self, channel):
        ready = min(self.reply_at, self.reverse_at)
        if self.now + self.timeout < ready:
            self.now += self.timeout
            raise TimeoutError("A's hard deadline")
        self.now = max(self.now, ready)
        if self.reverse_at < self.reply_at:
            self.reverse_at = math.inf
            return "V", 1, self.challenge, 0, b""
        return "D", 1, 0, 0, b""


class FailoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = directory.name
        make_cert(cls.directory)

    def decision(self, paths, *, adaptive=True, samples=(0.01,) * 4, payload=b"example",
                 confirm_floor=0.25, prepared=False, auth_rtt=0.0):
        tuning = {} if confirm_floor is None else {"confirm_floor": confirm_floor}
        client = SessionClient((1, 2), self.directory, secrets.token_bytes(32), adaptive=adaptive, **tuning)
        client._start = 0
        client._pending = payload
        if prepared:
            client._control = Mock()
            client._auth_rtt = auth_rtt
        for sample in samples:
            client._sample(sample)
        # Only the carrier and clock are simulated. The decision, deadlines,
        # marker handling and D reply validation run on the real client.
        self.client = client
        with ExitStack() as stack:
            stack.enter_context(patch("lab.session_client.time.monotonic", side_effect=lambda: paths.now))
            stack.enter_context(patch("lab.session_client._readable", side_effect=paths.readable))
            stack.enter_context(patch.object(client, "_query_exit", side_effect=paths.query))
            stack.enter_context(patch("lab.session_client.send_msg", side_effect=paths.send))
            stack.enter_context(patch("lab.session_client.recv_msg", side_effect=paths.receive))
            return client._receive_reply(paths, 1)

    def test_blackhole_switches_early_including_crossed_empty_ack(self):
        for payload in (b"request", b""):
            with self.subTest(payload=payload):
                p = Paths()
                with self.assertRaisesRegex(TimeoutError, "progress marker"):
                    self.decision(p, payload=payload)
                self.assertEqual(p.queries, 2)
                self.assertLess(p.now, 0.6)
                self.assertEqual(self.client.snapshot()["events"][-1]["event"], "early_failover")

    def test_healthy_and_delayed_a_keep_the_owner(self):
        for delay, expected_queries in ((0.01, 0), (0.12, 1), (0.18, 1), (0.43, 2)):
            with self.subTest(delay=delay):
                p = Paths(reply=delay, marker_delay=0.005)
                self.assertEqual(self.decision(p)[0], "D")
                self.assertEqual(p.queries, expected_queries)
                self.assertEqual(p.now, delay)

    def test_long_outbound_pause_keeps_a_on_reverse_proof(self):
        p = Paths(reply=0.43, marker_delay=0.42, reverse_delay=0.005)
        self.assertEqual(self.decision(p)[0], "D")
        self.assertEqual(p.queries, 1)
        self.assertEqual(p.now, p.reply_at)
        self.assertTrue(any(e["event"] == "reverse_proof" for e in self.client.snapshot()["events"]))

    def test_bidirectional_pause_can_look_like_failure(self):
        # A will recover before the original deadline, but no fresh evidence
        # in either direction is available at the early decision point.
        p = Paths(reply=0.43, marker_delay=0.42, reverse_delay=0.42)
        with self.assertRaisesRegex(TimeoutError, "progress marker"):
            self.decision(p)
        self.assertLess(p.now, p.reply_at)

    def test_default_waits_for_a_after_a_420ms_bidirectional_pause(self):
        p = Paths(reply=0.42, marker_delay=0.42, reverse_delay=0.42)
        self.assertEqual(self.decision(p, confirm_floor=None)[0], "D")
        self.assertEqual(p.now, p.reply_at)
        self.assertEqual(p.queries, 1)
        state = self.client.snapshot()
        self.assertEqual(state["confirm_floor_seconds"], 0.48)
        self.assertFalse(any(e["event"] == "early_failover" for e in state["events"]))

    def test_healthy_fast_a_needs_no_standby_query(self):
        p = Paths(reply=0.02)
        self.assertEqual(self.decision(p, confirm_floor=None)[0], "D")
        self.assertEqual(p.queries, 0)
        state = self.client.snapshot()
        self.assertEqual(state["suspect_floor_seconds"], 0.025)
        self.assertEqual(state["suspect_seconds"], 0.025)

    def test_jitter_increases_time_before_querying_b(self):
        p = Paths(reply=0.15)
        self.assertEqual(self.decision(p, samples=(0.01, 0.12, 0.015, 0.12), confirm_floor=None)[0], "D")
        self.assertEqual(p.queries, 0)
        self.assertGreater(self.client.snapshot()["suspect_seconds"], p.reply_at)

    def test_420ms_markers_can_prove_a_before_its_550ms_data_reply(self):
        p = Paths(reply=0.55, marker_delay=0.42, reverse_delay=0.42)
        self.assertEqual(self.decision(p, confirm_floor=None)[0], "D")
        self.assertEqual(p.now, p.reply_at)
        self.assertEqual(p.queries, 1)
        events = self.client.snapshot()["events"]
        proof = next(event for event in events if event["event"] == "reverse_proof")
        self.assertAlmostEqual(proof["elapsed_ms"], 450.0)

    def test_time_spent_on_b_does_not_shorten_a_marker_window(self):
        p = Paths(reply=0.57, marker_delay=0.45, reverse_delay=0.45)
        p.query_delay = 0.075
        self.assertEqual(self.decision(p, confirm_floor=None)[0], "D")
        self.assertEqual(p.queries, 1)
        sent = next(e for e in self.client.snapshot()["events"] if e["event"] == "marker_sent")
        self.assertAlmostEqual(sent["confirm_ms"] - sent["elapsed_ms"], 455.0)
        self.assertEqual(p.now, p.reply_at)

    def test_prepared_control_starts_both_proofs_together(self):
        p = Paths()
        p.query_delay = 0.080
        with self.assertRaisesRegex(TimeoutError, "progress marker"):
            self.decision(p, confirm_floor=None, prepared=True)
        self.assertEqual(p.queries, 2)
        self.assertAlmostEqual(p.now, 0.560)
        sent = next(e for e in self.client.snapshot()["events"] if e["event"] == "marker_sent")
        self.assertTrue(sent["parallel"])
        self.assertAlmostEqual(sent["sent_ms"], 25)
        self.assertAlmostEqual(sent["confirm_ms"], 480)

    def test_first_warm_status_can_already_confirm_owner_progress(self):
        p = Paths(reply=0.540, marker_delay=0.045)
        p.query_delay = 0.080
        self.assertEqual(self.decision(p, confirm_floor=None, prepared=True)[0], "D")
        self.assertEqual(p.queries, 1)
        self.assertAlmostEqual(p.now, 0.540)

    def test_slow_first_warm_status_preserves_clean_carrier_through_hard_deadline(self):
        p = Paths()
        p.query_delay = 0.145
        with self.assertRaisesRegex(TimeoutError, "hard deadline"):
            self.decision(p, confirm_floor=None, prepared=True, auth_rtt=0.150)
        events = self.client.snapshot()["events"]
        first = next(e for e in events if e["event"] == "standby_query")
        self.assertEqual((first["result"], first["budget_ms"]), ("ok", 200.0))
        self.assertTrue(any(e["event"] == "final_query_skipped" for e in events))
        self.assertEqual(p.queries, 1)
        self.assertIsNotNone(self.client._control)
        self.assertAlmostEqual(p.now, 0.600)

    def test_first_warm_budget_uses_hj_rtt_and_retains_a_priority(self):
        p = Paths(reply=0.042)
        p.query_delay = 0.125
        self.assertEqual(self.decision(p, prepared=True, auth_rtt=0.100)[0], "D")
        event = next(e for e in self.client.snapshot()["events"] if e["event"] == "standby_query")
        self.assertEqual((event["result"], event["budget_ms"]), ("owner_ready", 160.0))
        self.assertAlmostEqual(p.now, 0.042)

    def test_final_status_cannot_spend_a_100ms_budget_after_hard_deadline(self):
        p = Paths()
        p.query_delay = 0.085
        with self.assertRaisesRegex(TimeoutError, "hard deadline"):
            self.decision(p, confirm_floor=0.53, prepared=True, auth_rtt=0.085)
        skipped = next(e for e in self.client.snapshot()["events"] if e["event"] == "final_query_skipped")
        self.assertEqual((skipped["first_status_ms"], skipped["remaining_ms"]), (85.0, 70.0))
        self.assertEqual(p.queries, 1)
        self.assertAlmostEqual(p.now, 0.600)

    def test_floor_above_hard_timeout_only_uses_the_hard_deadline(self):
        p = Paths(reply=0.55)
        self.assertEqual(self.decision(p, confirm_floor=0.7)[0], "D")
        self.assertEqual(p.queries, 0)

    def test_floor_must_be_positive_and_finite(self):
        for value in (0, -1, math.inf, math.nan):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "confirm_floor"):
                self.decision(Paths(), confirm_floor=value)

    def test_late_reverse_proof_and_origin_notice_share_one_reply_budget(self):
        p = Paths(reply=0.01)
        self.decision(p)
        self.client._marker = 2
        frames = [("V", 1, 1, 0, b""), ("N", 1, 0, 0, b""), ("D", 1, 0, 0, b"")]
        with patch("lab.session_client.recv_msg", side_effect=frames), patch("lab.session_client._readable", return_value=True):
            self.assertEqual(self.client._receive_reply(p, 1)[0], "D")
        for invalid in (("V", 1, 1, 0, b""), ("V", 1, 7, 0, b""), ("V", 2, 2, 0, b"")):
            with self.subTest(invalid=invalid):
                with patch("lab.session_client.recv_msg", return_value=invalid), patch("lab.session_client._readable", return_value=True):
                    with self.assertRaises(FrameError):
                        self.client._receive_reply(p, 1)

    def test_unavailable_standby_preserves_original_hard_deadline(self):
        p = Paths()
        p.query_delay = 10.0
        with self.assertRaisesRegex(TimeoutError, "hard deadline"):
            self.decision(p)
        self.assertEqual(p.queries, 1)
        self.assertAlmostEqual(p.now, 0.6)
        self.assertEqual(p.timeout, 0.6)

    def test_a_readable_during_standby_query_wins(self):
        p = Paths(reply=0.31)
        p.query_delay = 0.04
        self.assertEqual(self.decision(p)[0], "D")
        self.assertEqual(p.queries, 2)
        self.assertEqual(p.now, p.reply_at)
        self.assertFalse(any(e["event"] == "early_failover" for e in self.client.snapshot()["events"]))

    def test_40ms_reply_with_a_silent_backup_delivers_at_40ms(self):
        p = Paths(reply=0.040)
        p.query_delay = 5.0
        self.assertEqual(self.decision(p, confirm_floor=None)[0], "D")
        self.assertEqual(p.now, 0.040)
        self.assertEqual(p.queries, 1)
        self.assertEqual(self.client.snapshot()["events"][-1]["result"], "owner_ready")

    def test_real_silent_backup_handshake_is_preempted_by_owner_socket(self):
        with ExitStack() as stack:
            backup = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            backup.settimeout(2)
            app, peer = socket.socketpair()
            stack.enter_context(app)
            stack.enter_context(peer)
            owner = Mock(wraps=app)
            owner.pending = Mock(return_value=0)
            client = SessionClient((1, backup.getsockname()[1]), self.directory, secrets.token_bytes(32))
            client._start = time.monotonic()
            for _ in range(4):
                client._sample(0.01)
            pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
            reply = pool.submit(client._receive_reply, owner, 1)
            silent, _ = backup.accept()
            stack.enter_context(silent)
            silent.settimeout(1)
            self.assertTrue(silent.recv(4096))  # B got ClientHello but never responds.
            send_msg(peer, "D", 1, 0, 0, b"owner")
            self.assertEqual(reply.result(timeout=1), ("D", 1, 0, 0, b"owner"))
            self.assertEqual(client.snapshot()["events"][-1]["result"], "owner_ready")
            # Drain any remaining ClientHello fragments until the peer closes.
            while silent.recv(4096):
                pass

    def test_authenticated_standby_returns_owner_marker_and_keeps_a_attached(self):
        with ExitStack() as stack:
            listener = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            token = secrets.token_bytes(32)
            target = stack.enter_context(SessionExit(listener.getsockname()[1], self.directory, token))
            client = SessionClient((target.port, target.port), self.directory, token)
            client._start = time.monotonic()
            owner = stack.enter_context(client._attach(target.port, 1))
            client._marker = 3
            send_msg(owner, "P", 1, 3, 0)
            send_msg(owner, "D", 1, 0, 0)
            self.assertEqual(recv_msg(owner), ("D", 1, 0, 0, b""))
            self.assertEqual(client._query_exit(owner, 1, 0, time.monotonic() + 1), (3, 0))
            send_msg(owner, "D", 1, 0, 0, b"live")
            self.assertEqual(recv_msg(owner), ("D", 1, 0, 4, b""))

    def test_partial_frame_keeps_its_original_read_deadline(self):
        p = Paths()
        p.first_byte_at = 0.015
        with self.assertRaisesRegex(TimeoutError, "hard deadline"):
            self.decision(p)
        self.assertAlmostEqual(p.now, 0.6)
        self.assertEqual(p.queries, 0)

    def test_warmup_fixed_mode_and_large_rtt_are_conservative(self):
        for kwargs in ({"adaptive": False}, {"samples": (0.01,)}, {"samples": (0.4,) * 6}):
            with self.subTest(kwargs=kwargs):
                p = Paths(reply=0.5)
                self.assertEqual(self.decision(p, **kwargs)[0], "D")
                self.assertEqual(p.queries, 0)

    def test_invalid_standby_disables_b_but_delivers_the_healthy_a_reply(self):
        for error in (ssl.SSLCertVerificationError("untrusted B"), FrameError("invalid status")):
            with self.subTest(error=error):
                p = Paths(reply=0.12)
                with patch.object(p, "query", side_effect=error):
                    self.assertEqual(self.decision(p)[0], "D")
                state = self.client.snapshot()
                self.assertEqual(state["standby_control"]["disabled_reason"], type(error).__name__)
                self.assertAlmostEqual(p.now, 0.12)
                with patch.object(self.client, "_connect_tls") as dial, self.assertRaises(type(error)):
                    self.client._attach(2, 2)
                dial.assert_not_called()
