"""Verify the synthetic UDP link inputs independently of Hysteria and WSL."""

from contextlib import ExitStack
import socket
import unittest
from unittest.mock import patch

from lab.hy2 import HOST, _LinkSampler, _Route


class LinkProfileTests(unittest.TestCase):
    def test_reproducible_independent_directions_and_observed_loss(self):
        def draw(stream):
            sampler = _LinkSampler("variable", stream)
            values = [sampler.sample() for _ in range(2000)]
            return values, sampler.snapshot()

        values, state = draw("17/A/to_exit")
        self.assertEqual((values, state), draw("17/A/to_exit"))
        for other in ("17/A/from_exit", "17/B/to_exit", "18/A/to_exit"):
            self.assertNotEqual(values, draw(other)[0])
        self.assertEqual(state["sampled_datagrams"], len(values))
        self.assertEqual(state["dropped_datagrams"], values.count(None))
        self.assertGreater(state["dropped_datagrams"], 0)
        self.assertEqual(state["dropped_datagrams"] + state["delayed_datagrams"], len(values))
        self.assertTrue(all(0.020 <= delay <= 0.044 for delay in values if delay is not None))

    def test_same_relay_keeps_fifo_and_sums_link_and_scenario_delays(self):
        with ExitStack() as stack:
            receiver, front, leg = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                                    for _ in range(3)]
            for sock in (receiver, front, leg):
                sock.bind((HOST, 0))
            receiver.settimeout(1)
            address = receiver.getsockname()
            route = _Route(address, front, [leg])
            now = stack.enter_context(patch("lab.hy2.time.monotonic", return_value=5.0))
            route._send_or_queue("to_exit", b"startup", address, leg)
            self.assertEqual(receiver.recv(32), b"startup")
            route.set_link_profile("regional", 17, "A")
            route.delay(0.1, direction="to_exit", duration=0.001)
            route._send_or_queue("to_exit", b"first", address, leg)
            now.return_value = 5.010
            route._send_or_queue("to_exit", b"next", address, leg)
            now.return_value = 5.110
            route._release_due()
            self.assertEqual(route.snapshot()["request_queue"]["pending"], 2)
            now.return_value = 5.120
            route._release_due()
            self.assertEqual([receiver.recv(32), receiver.recv(32)], [b"first", b"next"])
            state = route.link_snapshot()
            self.assertEqual(state["to_exit"], {"stream_seed": "17/A/to_exit", "sampled_datagrams": 2,
                                               "delayed_datagrams": 2, "dropped_datagrams": 0,
                                               "forwarded_datagrams": 2})
            self.assertEqual(state["from_exit"]["sampled_datagrams"], 0)

    def test_lan_samples_have_no_delay_or_loss(self):
        sampler = _LinkSampler("lan", "0/A/to_exit")
        self.assertEqual([sampler.sample() for _ in range(3)], [0.0] * 3)
        self.assertEqual(sampler.snapshot()["delayed_datagrams"], 0)
        self.assertEqual(sampler.snapshot()["dropped_datagrams"], 0)
