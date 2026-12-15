"""A slowly fragmented frame must spend only one socket timeout."""

import unittest
from unittest.mock import Mock, patch

from lab.session_wire import recv_msg, send_msg


class SlowSocket:
    """Each small fragment arrives after a fixed simulated delay."""

    def __init__(self, payload, timeout):
        sender = Mock()
        send_msg(sender, "D", 1, 0, 0, payload)
        self.input = sender.sendall.call_args.args[0]
        self.timeout = timeout
        self.now = 0.0

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value

    def recv_into(self, view):
        delay = 0.25
        if delay > self.timeout:
            self.now += self.timeout
            raise TimeoutError("next fragment did not arrive in time")
        self.now += delay
        count = min(16, len(view), len(self.input))
        view[:count] = self.input[:count]
        self.input = self.input[count:]
        return count


class WireDeadlineTests(unittest.TestCase):
    def test_header_and_body_share_deadline(self):
        # Header consumes two reads (0.5s). Body needs another two.
        sock = SlowSocket(b"a" * 32, 0.875)
        with patch("lab.session_wire.monotonic", side_effect=lambda: sock.now):
            with self.assertRaises(TimeoutError):
                recv_msg(sock)
        self.assertEqual(sock.now, 0.875)
        self.assertEqual(len(sock.input), 16)
        self.assertEqual(sock.gettimeout(), 0.875)

    def test_fragmented_frame_completes_before_deadline(self):
        payload = b"a" * 32
        sock = SlowSocket(payload, 1.125)
        with patch("lab.session_wire.monotonic", side_effect=lambda: sock.now):
            self.assertEqual(recv_msg(sock), ("D", 1, 0, 0, payload))
        self.assertEqual(sock.now, 1.0)
        self.assertEqual(sock.gettimeout(), 1.125)
