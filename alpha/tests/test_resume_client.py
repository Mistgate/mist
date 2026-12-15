"""Client behavior when the exit commits a resume but its acknowledgement is lost."""

from contextlib import ExitStack
import secrets
import socket
import ssl
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from lab.certs import make_cert
from lab.session_client import SessionClient
from lab.session_exit import SessionExit
from lab.session_wire import FrameError, RESUME_ALPN, recv_msg, send_msg


class ResumeClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.directory = temp.name
        make_cert(cls.directory)

    def setUp(self):
        self.token = secrets.token_bytes(32)
        self.client = SessionClient((1, 2), self.directory, self.token)
        self.client._start = time.monotonic()

    def test_first_k_lost_after_commit_retains_origin_and_reconciles_once(self):
        with ExitStack() as stack:
            listener = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            listener.settimeout(2)
            exit_ = stack.enter_context(SessionExit(listener.getsockname()[1], self.directory, self.token))
            a = stack.enter_context(self.client._attach(exit_.port, 1))
            origin = stack.enter_context(listener.accept()[0])
            origin.settimeout(2)
            origin_in = stack.enter_context(origin.makefile("rb"))
            send_msg(a, "D", 1, 0, 0, b"abc")
            self.assertEqual(origin_in.read(3), b"abc")
            # The exit committed abc. Its D acknowledgement never reached the client.
            self.client._pending = b"abcdef"
            a.close()
            reply = exit_._send_attach_reply
            dropped = False

            def lose_first_k(channel, epoch):
                nonlocal dropped
                if not dropped:
                    dropped = True
                    raise ConnectionResetError("lost first K")
                return reply(channel, epoch)

            stack.enter_context(patch.object(exit_, "_send_attach_reply", side_effect=lose_first_k))
            sends = stack.enter_context(patch("lab.session_client.send_msg", wraps=send_msg))
            b = stack.enter_context(self.client._attach(exit_.port, 2))
            first, retry = (call.args for call in sends.call_args_list)
            self.assertIsNot(first[0], retry[0])
            self.assertEqual(first[1:5], ("T", 2, 0, 0))
            self.assertEqual(first[1:5], retry[1:5])
            self.assertEqual(len(first[5]), 49)
            self.assertEqual(first[5][:32], self.token)
            self.assertEqual(first[5][:-1], retry[5][:-1])
            self.assertEqual((first[5][-1], retry[5][-1]), (1, 2))
            self.assertEqual(self.client._pending, b"def")
            send_msg(b, "D", 2, self.client._up, 0, self.client._pending)
            self.assertEqual(recv_msg(b), ("D", 2, 0, 6, b""))
            self.assertEqual(origin_in.read(3), b"def")
            self.assertEqual(exit_.snapshot()["attachments"], [1, 2])
            self.assertEqual(exit_.snapshot()["resume_rebinds"], 1)
            state = self.client.snapshot()
            self.assertEqual((state["resume_attempts"], state["resume_retries"]), (2, 1))

    def test_no_retry_for_legacy_resume_or_confirmed_protocol_failure(self):
        for alpn, reply, error in ((None, ConnectionError("lost K"), ConnectionError),
                                   (RESUME_ALPN, ("K", 2, 0, 99, b""), FrameError),
                                   (RESUME_ALPN, ssl.SSLError("fatal alert"), ssl.SSLError)):
            with self.subTest(alpn=alpn, error=error):
                channel = Mock()
                channel.selected_alpn_protocol.return_value = alpn
                with patch.object(self.client, "_connect_tls", return_value=channel) as dial, \
                     patch("lab.session_client.send_msg") as send, \
                     patch("lab.session_client.recv_msg", side_effect=[reply]):
                    with self.assertRaises(error):
                        self.client._attach(2, 2)
                dial.assert_called_once()
                self.assertEqual(send.call_args.args[1], "r" if alpn is None else "T")
                channel.close.assert_called_once()

    def test_ambiguous_retry_requires_negotiated_support_again(self):
        first, second = Mock(), Mock()
        first.selected_alpn_protocol.return_value = RESUME_ALPN
        second.selected_alpn_protocol.return_value = None
        with patch.object(self.client, "_connect_tls", side_effect=[first, second]), \
             patch("lab.session_client.send_msg") as send, \
             patch("lab.session_client.recv_msg", side_effect=TimeoutError()):
            with self.assertRaisesRegex(FrameError, "capability lost"):
                self.client._attach(2, 2)
        send.assert_called_once()
        second.close.assert_called_once()

    def test_two_silent_carriers_share_a_bounded_budget(self):
        now = [10.0]
        channels = [Mock(), Mock()]
        for channel in channels:
            channel.selected_alpn_protocol.return_value = RESUME_ALPN
        deadlines = []

        def dial(port, deadline):
            index = len(deadlines)
            deadlines.append(deadline)
            now[0] += 0.4  # Connect and handshake consume part of each attempt.
            return channels[index]

        def timeout(channel):
            remaining = channel.settimeout.call_args.args[0]
            self.assertAlmostEqual(remaining, 0.2)
            now[0] += remaining
            raise TimeoutError("no K")

        with patch("lab.session_client.time.monotonic", side_effect=lambda: now[0]), \
             patch.object(self.client, "_connect_tls", side_effect=dial), \
             patch("lab.session_client.send_msg"), patch("lab.session_client.recv_msg", side_effect=timeout):
            with self.assertRaises(TimeoutError):
                self.client._attach(2, 2)
        self.assertEqual(len(deadlines), 2)
        self.assertAlmostEqual(deadlines[0], 10.6)
        self.assertAlmostEqual(deadlines[1], 11.2)
        self.assertAlmostEqual(now[0], 11.2)
        self.assertEqual(self.client.snapshot()["epoch"], 0)
        for channel in channels:
            channel.close.assert_called_once()
