"""Observe session continuity from real TLS channels and the origin's TCP socket."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import secrets
import select
import socket
import ssl
import tempfile
import time
import unittest

from lab.certs import make_cert
from lab.session_exit import SessionExit
from lab.session_wire import CONTROL_ALPN, FrameError, MAX_DATA, RESUME_ALPN, recv_msg, send_msg


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("origin closed before delivering expected bytes")
        data.extend(chunk)
    return bytes(data)


class SessionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = Path(directory.name)
        cert, _ = make_cert(cls.directory)
        cls.tls = ssl.create_default_context(cafile=str(cert))
        cls.retry_tls = ssl.create_default_context(cafile=str(cert))
        cls.retry_tls.set_alpn_protocols([RESUME_ALPN])
        cls.control_tls = ssl.create_default_context(cafile=str(cert))
        cls.control_tls.set_alpn_protocols([CONTROL_ALPN])

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.token = secrets.token_bytes(32)
        self.listener = self.stack.enter_context(socket.socket())
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(3)

    def start_exit(self, ttl=15):
        port = self.listener.getsockname()[1]
        self.exit = self.stack.enter_context(SessionExit(port, self.directory, self.token, ttl=ttl))

    def channel(self, *, retry=False, control=False):
        raw = self.stack.enter_context(socket.create_connection(("127.0.0.1", self.exit.port), 3))
        tls = self.control_tls if control else self.retry_tls if retry else self.tls
        return self.stack.enter_context(tls.wrap_socket(raw, server_hostname="localhost"))

    def open(self, op="O"):
        channel = self.channel()
        send_msg(channel, op, 1, 0, 0, self.token)
        self.assertEqual(recv_msg(channel), ("K", 1, 0, 0, b""))
        origin = self.stack.enter_context(self.listener.accept()[0])
        origin.settimeout(3)
        return channel, origin

    def assert_rejected(self, sock, *frame):
        def attempt():
            send_msg(sock, *frame)
            return recv_msg(sock)

        # Keep deliberate writes on retired TLS channels off the live owner's
        # thread. Some OpenSSL builds carry the prior socket error into its read.
        with ThreadPoolExecutor(1) as peer:
            with self.assertRaises((ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError)):
                peer.submit(attempt).result(timeout=4)

    def assert_no_new_origin(self):
        self.assertFalse(select.select([self.listener], [], [], 0.05)[0], "exit dialed a second origin")

    def downstream(self, channel, epoch, upstream_end, ack, expected):
        # A server may return an empty D if its upstream reader has not yet collected the echo.
        deadline = time.monotonic() + 3
        observed = bytearray()
        while len(observed) < len(expected) and time.monotonic() < deadline:
            delivered = ack + len(observed)
            send_msg(channel, "D", epoch, upstream_end, delivered)
            op, actual_epoch, pos, committed, chunk = recv_msg(channel)
            self.assertEqual((op, actual_epoch, pos, committed), ("D", epoch, delivered, upstream_end))
            observed.extend(chunk)
        self.assertEqual(bytes(observed), expected)

    def test_lost_reply_replays_without_duplicate_origin_write(self):
        self.start_exit()
        a, origin = self.open()
        request = b"one upstream write"
        reply = b"answer"
        origin.sendall(reply)
        send_msg(a, "D", 1, 0, 0, request)
        self.assertEqual(read_exact(origin, len(request)), request)
        op, epoch, pos, committed, chunk = recv_msg(a)
        self.assertEqual((op, epoch, pos, committed), ("D", 1, 0, len(request)))
        self.assertTrue(reply.startswith(chunk))
        deadline = time.monotonic() + 3
        while chunk != reply and time.monotonic() < deadline:
            # Observe the server's actual reply, without advancing the simulated client's ACKs.
            send_msg(a, "D", 1, len(request), 0)
            op, epoch, pos, committed, chunk = recv_msg(a)
            self.assertEqual((op, epoch, pos, committed), ("D", 1, 0, len(request)))
        self.assertEqual(chunk, reply, "loss must cover actual downstream bytes and an upstream ACK")
        a.close()

        b = self.channel()
        send_msg(b, "R", 2, 0, 0, self.token)
        self.assertEqual(recv_msg(b), ("K", 2, 0, len(request), b""))
        send_msg(b, "D", 2, 0, 0, request)
        op, epoch, pos, committed, chunk = recv_msg(b)
        self.assertEqual((op, epoch, pos, committed), ("D", 2, 0, len(request)))
        self.assertTrue(reply.startswith(chunk))
        self.downstream(b, 2, len(request), len(chunk), reply[len(chunk):])

        marker = b"next write"
        send_msg(b, "D", 2, len(request), len(reply), marker)
        self.assertEqual(recv_msg(b)[3], len(request) + len(marker))
        self.assertEqual(read_exact(origin, len(marker)), marker, "duplicate write reached the origin")
        self.assert_no_new_origin()

    def test_old_carrier_and_repeated_epoch_cannot_displace_new_owner(self):
        self.start_exit()
        a, origin = self.open()
        b = self.channel()
        send_msg(b, "R", 2, 0, 0, self.token)
        self.assertEqual(recv_msg(b), ("K", 2, 0, 0, b""))
        self.assert_rejected(a, "D", 1, 0, 0, b"stale")
        self.assert_rejected(self.channel(), "R", 2, 0, 0, self.token)
        send_msg(b, "D", 2, 0, 0, b"live")
        self.assertEqual(recv_msg(b), ("D", 2, 0, 4, b""))
        self.assertEqual(read_exact(origin, 4), b"live")
        self.assert_no_new_origin()

    def test_resume_retry_preserves_offsets_and_fences_both_old_carriers(self):
        self.start_exit()
        a, origin = self.open()
        send_msg(a, "D", 1, 0, 0, b"once")
        self.assertEqual(recv_msg(a), ("D", 1, 0, 4, b""))
        origin.sendall(b"answer")
        self.downstream(a, 1, 4, 0, b"answer")
        first = self.channel(retry=True)
        operation = self.token + secrets.token_bytes(16)
        send_msg(first, "T", 2, 0, 2, operation + b"\x01")
        self.assertEqual(recv_msg(first), ("K", 2, 2, 4, b""))
        self.assertEqual(recv_msg(first)[0], "N")
        self.assert_rejected(a, "D", 1, 4, 2, b"late")
        # A different operation, an updated offset or a repeated ordinal cannot take over.
        for pos, ack, body in ((0, 2, operation + b"\x01"), (1, 2, operation + b"\x02"),
                               (0, 3, operation + b"\x02"), (0, 2, self.token + secrets.token_bytes(16) + b"\x02")):
            self.assert_rejected(self.channel(retry=True), "T", 2, pos, ack, body)
        second = self.channel(retry=True)
        send_msg(second, "T", 2, 0, 2, operation + b"\x02")
        self.assertEqual(recv_msg(second), ("K", 2, 2, 4, b""))
        self.assertEqual(recv_msg(second)[0], "N")
        self.assert_rejected(first, "D", 2, 4, 2, b"late")
        send_msg(second, "D", 2, 4, 2, b"next")
        self.assertEqual(recv_msg(second), ("D", 2, 2, 8, b"swer"))
        self.assertEqual(read_exact(origin, 8), b"oncenext")
        self.assert_rejected(self.channel(retry=True), "T", 2, 0, 2, operation + b"\x02")
        state = self.exit.snapshot()
        self.assertEqual((state["attachments"], state["resume_rebinds"]), ([1, 2], 1))
        self.assert_no_new_origin()

    def test_attempt_two_can_arrive_first_and_late_attempt_one_stays_fenced(self):
        self.start_exit()
        _, origin = self.open()
        operation = self.token + secrets.token_bytes(16)
        self.assert_rejected(self.channel(), "T", 2, 0, 0, operation + b"\x01")
        bad_token = bytes([self.token[0] ^ 1]) + self.token[1:]
        self.assert_rejected(self.channel(retry=True), "T", 2, 0, 0, bad_token + operation[32:] + b"\x01")
        for ordinal in (0, 3):
            self.assert_rejected(self.channel(retry=True), "T", 2, 0, 0, operation + bytes([ordinal]))
        b = self.channel(retry=True)
        send_msg(b, "T", 2, 0, 0, operation + b"\x02")
        self.assertEqual(recv_msg(b), ("K", 2, 0, 0, b""))
        for ordinal in (1, 2):
            self.assert_rejected(self.channel(retry=True), "T", 2, 0, 0, operation + bytes([ordinal]))
        send_msg(b, "D", 2, 0, 0, b"ok")
        self.assertEqual(recv_msg(b)[3], 2)
        self.assertEqual(read_exact(origin, 2), b"ok")
        self.assertEqual(self.exit.snapshot()["resume_rebinds"], 0)

    def test_resume_receipt_cannot_reopen_an_expired_origin(self):
        self.start_exit(ttl=0.25)
        _, origin = self.open()
        operation = self.token + secrets.token_bytes(16)
        first = self.channel(retry=True)
        send_msg(first, "T", 2, 0, 0, operation + b"\x01")
        self.assertEqual(recv_msg(first), ("K", 2, 0, 0, b""))
        first.close()
        self.assertEqual(origin.recv(1), b"")
        self.assert_rejected(self.channel(retry=True), "T", 2, 0, 0, operation + b"\x02")
        self.assertEqual(self.exit.snapshot()["terminal_reason"], "ttl")
        self.assert_no_new_origin()

    def test_current_owners_first_data_frame_seals_resume_even_without_new_bytes(self):
        self.start_exit()
        _, origin = self.open()
        operation = self.token + secrets.token_bytes(16)
        b = self.channel(retry=True)
        send_msg(b, "T", 2, 0, 0, operation + b"\x01")
        self.assertEqual(recv_msg(b), ("K", 2, 0, 0, b""))
        send_msg(b, "D", 2, 0, 0)
        self.assertEqual(recv_msg(b), ("D", 2, 0, 0, b""))
        self.assert_rejected(self.channel(retry=True), "T", 2, 0, 0, operation + b"\x02")
        send_msg(b, "D", 2, 0, 0, b"ok")
        self.assertEqual(recv_msg(b)[3], 2)
        self.assertEqual(read_exact(origin, 2), b"ok")

    def test_rejected_attaches_leave_origin_and_epoch_intact(self):
        self.start_exit()
        other_token = bytes([self.token[0] ^ 1]) + self.token[1:]
        self.assert_rejected(self.channel(), "O", 1, 0, 0, other_token)
        self.assert_no_new_origin()
        _, origin = self.open()
        for frame in [
            ("O", 1, 0, 0, self.token),
            ("R", 2, 0, 0, other_token),
            ("R", 2, 1, 0, self.token),
            ("R", 2, 0, 1, self.token),
        ]:
            with self.subTest(op=frame[0], offsets=frame[2:4]):
                self.assert_rejected(self.channel(), *frame)
        b = self.channel()
        send_msg(b, "R", 2, 0, 0, self.token)
        self.assertEqual(recv_msg(b), ("K", 2, 0, 0, b""))
        send_msg(b, "D", 2, 0, 0, b"ok")
        self.assertEqual(recv_msg(b)[3], 2)
        self.assertEqual(read_exact(origin, 2), b"ok")
        self.assert_no_new_origin()

    def test_frame_size_bound(self):
        self.start_exit()
        a, origin = self.open()
        with self.assertRaises(FrameError):
            send_msg(a, "D", 1, 0, 0, bytes(MAX_DATA + 1))
        data = b"x" * MAX_DATA
        send_msg(a, "D", 1, 0, 0, data)
        self.assertEqual(recv_msg(a)[3], MAX_DATA)
        self.assertEqual(read_exact(origin, MAX_DATA), data)

    def test_unacknowledged_downstream_data_stays_in_one_bounded_window(self):
        self.start_exit()
        a, origin = self.open()
        data = bytes(range(251)) * (2 * MAX_DATA // 251 + 1)
        origin.sendall(data)
        deadline = time.monotonic() + 3
        first = b""
        while not first and time.monotonic() < deadline:
            send_msg(a, "D", 1, 0, 0)
            _, _, _, _, first = recv_msg(a)
        self.assertTrue(first)
        self.assertLessEqual(len(first), MAX_DATA)
        self.assertTrue(data.startswith(first))
        for _ in range(3):
            send_msg(a, "D", 1, 0, 0)
            self.assertEqual(recv_msg(a), ("D", 1, 0, 0, first))
        self.assertEqual(self.exit.snapshot()["down_bytes"], len(first))

        # An ACK for part of the first chunk must leave only its suffix to replay on B.
        split = len(first) // 2
        b = self.channel()
        send_msg(b, "R", 2, 0, split, self.token)
        self.assertEqual(recv_msg(b), ("K", 2, split, 0, b""))
        self.downstream(b, 2, 0, split, data[split:])
        self.assert_no_new_origin()

    def test_standby_status_reads_only_the_current_owners_marker(self):
        self.start_exit()
        self.assert_rejected(self.channel(), "Q", 1, 0, 0, self.token)
        a, origin = self.open()
        last_seen = self.exit._last_seen

        def status(epoch):
            with self.channel() as reader:
                send_msg(reader, "Q", epoch, 0, 0, self.token)
                return recv_msg(reader)

        self.assertEqual(status(1), ("S", 1, 0, 0, b""))
        self.assert_rejected(self.channel(), "Q", 1, 0, 0, bytes(32))
        self.assert_rejected(self.channel(), "Q", 2, 0, 0, self.token)
        self.assert_rejected(self.channel(), "P", 1, 1, 0)
        self.assertEqual(self.exit._last_seen, last_seen)
        send_msg(a, "P", 1, 1, 0)
        send_msg(a, "D", 1, 0, 0, b"a")
        self.assertEqual(recv_msg(a), ("D", 1, 0, 1, b""))
        self.assertEqual(status(1), ("S", 1, 1, 1, b""))
        self.assertEqual(self.exit.snapshot()["attachments"], [1])
        b = self.channel()
        send_msg(b, "R", 2, 1, 0, self.token)
        self.assertEqual(recv_msg(b), ("K", 2, 0, 1, b""))
        self.assert_rejected(a, "P", 1, 2, 0)
        self.assertEqual(status(2), ("S", 2, 0, 1, b""))
        send_msg(b, "D", 2, 1, 0, b"b")
        self.assertEqual(recv_msg(b), ("D", 2, 0, 2, b""))
        self.assertEqual(read_exact(origin, 2), b"ab")
        self.assert_no_new_origin()

    def test_reverse_challenge_returns_on_a_without_sending_data_or_renewing_session(self):
        self.start_exit()
        a, origin = self.open("o")
        last_seen = self.exit._last_seen
        for _ in range(2):
            with self.channel() as b:
                send_msg(b, "Q", 1, 7, 0, self.token)
                self.assertEqual(recv_msg(b), ("S", 1, 0, 0, b""))
        self.assertEqual(recv_msg(a), ("V", 1, 7, 0, b""))
        self.assertFalse(select.select([a, origin], [], [], 0.05)[0])
        self.assertEqual(self.exit._last_seen, last_seen)
        self.assertEqual(self.exit.snapshot()["attachments"], [1])
        send_msg(a, "D", 1, 0, 0, b"still on A")
        self.assertEqual(recv_msg(a)[3], 10)
        self.assertEqual(read_exact(origin, 10), b"still on A")

    def standby(self):
        channel = self.channel(control=True)
        self.assertEqual(channel.selected_alpn_protocol(), CONTROL_ALPN)
        send_msg(channel, "H", 1, 0, 0, self.token)
        self.assertEqual(recv_msg(channel), ("J", 1, 0, 0, b""))
        return channel

    def test_warm_queries_reuse_one_slot_and_leave_owner_and_ttl_untouched(self):
        self.start_exit()
        a, origin = self.open("o")
        last_seen = self.exit._last_seen
        b = self.standby()
        self.assert_rejected(self.channel(control=True), "H", 1, 0, 0, self.token)
        for marker in (1, 2):
            send_msg(b, "Q", 1, marker, 0, self.token)
            self.assertEqual(recv_msg(b), ("S", 1, 0, 0, b""))
            self.assertEqual(recv_msg(a), ("V", 1, marker, 0, b""))
        self.assertEqual(self.exit._last_seen, last_seen)
        snapshot = self.exit.snapshot()
        self.assertEqual((snapshot["attachments"], snapshot["standby_opens"],
                          snapshot["standby_queries"], snapshot["standby_promotions"]), ([1], 1, 2, 0))
        self.assert_rejected(b, "D", 1, 0, 0, b"wrong")
        send_msg(a, "D", 1, 0, 0, b"right")
        self.assertEqual(recv_msg(a)[3], 5)
        self.assertEqual(read_exact(origin, 5), b"right")
        self.assert_no_new_origin()

    def test_warm_resume_can_rebind_after_lost_confirmation(self):
        self.start_exit()
        a, origin = self.open()
        b = self.standby()
        operation = self.token + secrets.token_bytes(16)
        send_msg(b, "T", 2, 0, 0, operation + bytes([1]))
        # Retry on a fresh TLS channel before consuming the first K.
        deadline = time.monotonic() + 2
        while self.exit.snapshot()["epoch"] == 1 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(self.exit.snapshot()["standby_promotions"], 1)
        second = self.channel(retry=True)
        send_msg(second, "T", 2, 0, 0, operation + bytes([2]))
        self.assertEqual(recv_msg(second), ("K", 2, 0, 0, b""))
        self.assertEqual(recv_msg(b), ("K", 2, 0, 0, b""))
        self.assert_rejected(a, "D", 1, 0, 0, b"late")
        self.assert_rejected(b, "D", 2, 0, 0, b"stale")
        send_msg(second, "D", 2, 0, 0, b"once")
        self.assertEqual(recv_msg(second)[3], 4)
        self.assertEqual(read_exact(origin, 4), b"once")
        self.assertEqual(self.exit.snapshot()["resume_rebinds"], 1)
        self.assert_no_new_origin()

    def test_warm_authentication_and_invalidation_on_fresh_resume(self):
        self.start_exit()
        _, origin = self.open()
        for epoch, token in ((1, secrets.token_bytes(32)), (2, self.token)):
            self.assert_rejected(self.channel(control=True), "H", epoch, 0, 0, token)
        operation = self.token + secrets.token_bytes(16) + bytes([1])
        self.assert_rejected(self.channel(control=True), "T", 2, 0, 0, operation)
        b = self.standby()
        fresh = self.channel(retry=True)
        send_msg(fresh, "T", 2, 0, 0, operation)
        self.assertEqual(recv_msg(fresh), ("K", 2, 0, 0, b""))
        self.assert_rejected(b, "Q", 1, 0, 0, self.token)
        send_msg(fresh, "D", 2, 0, 0, b"live")
        self.assertEqual(recv_msg(fresh)[3], 4)
        self.assertEqual(read_exact(origin, 4), b"live")
        self.assertEqual(self.exit.snapshot()["standby_promotions"], 0)

    def test_warm_channel_does_not_keep_detached_session_alive(self):
        self.start_exit(ttl=0.5)
        a, origin = self.open()
        b = self.standby()
        a.close()
        send_msg(b, "Q", 1, 0, 0, self.token)
        self.assertEqual(recv_msg(b), ("S", 1, 0, 0, b""))
        self.assertEqual(origin.recv(1), b"")
        self.assert_rejected(b, "Q", 1, 0, 0, self.token)
        self.assertEqual(self.exit.snapshot()["terminal_reason"], "ttl")

    def test_warm_channel_survives_three_idle_intervals_while_owner_reads_file(self):
        self.start_exit(ttl=0.45)
        a, origin = self.open()
        b = self.standby()
        request = b"GET /file HTTP/1.0\r\n\r\n"
        send_msg(a, "D", 1, 0, 0, request)
        self.assertEqual(recv_msg(a)[3], len(request))
        self.assertEqual(read_exact(origin, len(request)), request)
        delivered = 0
        for sequence in range(10):
            chunk = bytes([sequence]) * 128
            origin.sendall(chunk)
            self.downstream(a, 1, len(request), delivered, chunk)
            delivered += len(chunk)
            time.sleep(0.15)
        a.close()
        send_msg(b, "T", 2, len(request), delivered, self.token + secrets.token_bytes(16) + bytes([1]))
        self.assertEqual(recv_msg(b), ("K", 2, delivered, len(request), b""))
        origin.sendall(b"tail")
        self.assertEqual(recv_msg(b), ("N", 2, 0, 0, b""))
        self.downstream(b, 2, len(request), delivered, b"tail")
        state = self.exit.snapshot()
        self.assertEqual((state["standby_opens"], state["standby_queries"], state["standby_promotions"]),
                         (1, 0, 1))
        self.assertEqual((state["up_bytes"], state["down_bytes"]), (len(request), delivered + 4))
        self.assert_no_new_origin()

    def test_expired_detached_session_cannot_resume_or_redial(self):
        self.start_exit(ttl=0.25)
        a, origin = self.open()
        a.close()
        self.assertEqual(origin.recv(1), b"", "expiry must release the origin TCP socket")
        self.assert_rejected(self.channel(), "R", 2, 0, 0, self.token)
        self.assert_rejected(self.channel(), "O", 1, 0, 0, self.token)
        self.assert_no_new_origin()

    def test_one_readiness_hint_per_chunk_and_fresh_hint_on_resume(self):
        self.start_exit()
        a, origin = self.open("o")
        data = b"unsolicited origin bytes"
        origin.sendall(data)
        self.assertEqual(recv_msg(a), ("N", 1, 0, 0, b""))
        self.assertEqual(a.pending(), 0)
        self.assertFalse(select.select([a], [], [], 0.05)[0], "duplicate hint before pull")
        send_msg(a, "D", 1, 0, 0)
        self.assertEqual(recv_msg(a), ("D", 1, 0, 0, data))
        self.assertFalse(select.select([a], [], [], 0.05)[0], "duplicate hint before ACK")

        b = self.channel()
        send_msg(b, "r", 2, 0, 1, self.token)
        self.assertEqual(recv_msg(b), ("K", 2, 1, 0, b""))
        self.assertEqual(recv_msg(b), ("N", 2, 0, 0, b""))
        send_msg(b, "D", 2, 0, 1)
        self.assertEqual(recv_msg(b), ("D", 2, 1, 0, data[1:]))
        send_msg(b, "D", 2, 0, len(data))
        self.assertEqual(recv_msg(b), ("D", 2, len(data), 0, b""))
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(recv_msg(b), ("N", 2, 0, 0, b""))
        send_msg(b, "D", 2, 0, len(data))
        self.assertEqual(recv_msg(b), ("C", 2, len(data), 0, b""))

    def test_multiple_frames_buffered_in_one_tls_record(self):
        self.start_exit()
        a, origin = self.open("o")

        class FrameBatch(bytearray):
            sendall = bytearray.extend

        batch = FrameBatch()
        send_msg(batch, "D", 1, 0, 0, b"a")
        send_msg(batch, "D", 1, 1, 0, b"b")
        a.sendall(batch)
        self.assertEqual(recv_msg(a), ("D", 1, 0, 1, b""))
        self.assertEqual(recv_msg(a), ("D", 1, 0, 2, b""))
        self.assertEqual(read_exact(origin, 2), b"ab")

    def test_origin_eof_never_creates_replacement_tcp_stream(self):
        self.start_exit()
        a, origin = self.open()
        origin.shutdown(socket.SHUT_RDWR)
        origin.close()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            send_msg(a, "D", 1, 0, 0)
            reply = recv_msg(a)
            if reply[0] == "C":
                break
            self.assertEqual(reply, ("D", 1, 0, 0, b""))
        else:
            self.fail("terminal upstream EOF was not signalled")
        self.assert_rejected(self.channel(), "R", 2, 0, 0, self.token)
        self.assert_rejected(self.channel(), "O", 1, 0, 0, self.token)
        self.assert_no_new_origin()
