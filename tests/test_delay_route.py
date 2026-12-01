"""Exercise the UDP relay's transient delay, FIFO drain and hard cut."""

import socket
import time
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from lab.hy2 import HOST, _relay, _Route


class DelayRouteTests(unittest.TestCase):
    def test_duplex_pause_uses_one_deadline_for_early_and_late_arrivals(self):
        with ExitStack() as stack:
            client, server, front, leg = [
                stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(4)
            ]
            for sock in (client, server, front, leg):
                sock.bind((HOST, 0))
                sock.settimeout(1)
            clock = stack.enter_context(patch("lab.hy2.time"))
            route = _Route(server.getsockname(), front, [leg])
            clock.monotonic.return_value = 5.0
            route.pause(0.42)
            for elapsed, data in [(0.01, b"early"), (0.40, b"late")]:
                clock.monotonic.return_value = 5.0 + elapsed
                route._send_or_queue("to_exit", data, server.getsockname(), leg)
                route._send_or_queue("from_exit", data, client.getsockname(), leg)
            clock.monotonic.return_value = 5.4199
            route._release_due()
            for name in ("request_queue", "reply_queue"):
                self.assertEqual(route.snapshot()[name]["pending"], 2)
            self.assertEqual(route.snapshot()["legs"][0]["bytes_from_exit"], 0)
            clock.monotonic.return_value = 5.420001
            route._release_due()
            for receiver in (client, server):
                self.assertEqual([receiver.recv(16), receiver.recv(16)], [b"early", b"late"])
            leg_counts = route.snapshot()["legs"][0]
            self.assertEqual((leg_counts["bytes_to_exit"], leg_counts["bytes_from_exit"]), (9, 9))
            for name in ("request_queue", "reply_queue"):
                timing = route.snapshot()[name]["hold"]
                self.assertEqual((timing["held"], timing["released"]), (2, 2))
                self.assertAlmostEqual(timing["first_arrival_ms"], 10.0)
                self.assertAlmostEqual(timing["first_release_ms"], 420.001)
                self.assertAlmostEqual(timing["last_release_ms"], 420.001)

    def test_expiration_and_cut_with_pending_datagrams(self):
        with ExitStack() as stack:
            client, front, leg = [
                stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(3)
            ]
            for sock in (client, front, leg):
                sock.bind((HOST, 0))
            client.settimeout(1)
            address = client.getsockname()
            route = _Route(address, front, [leg])
            clock = stack.enter_context(patch("lab.hy2.time"))
            clock.monotonic.return_value = 10.0
            route.delay(0.5, duration=0.2, direction="both")
            route._send_or_queue("to_exit", b"request", address, leg)
            route._send_or_queue("from_exit", b"first", address, leg)
            clock.monotonic.return_value = 10.25
            route._send_or_queue("from_exit", b"after window", address, leg)
            route._release_due()
            self.assertEqual(route.snapshot()["reply_queue"]["pending"], 2)

            clock.monotonic.return_value = 10.5
            route._release_due()
            self.assertEqual(client.recv(32), b"request")
            self.assertEqual([client.recv(32), client.recv(32)], [b"first", b"after window"])
            route._send_or_queue("from_exit", b"immediate", address, leg)
            self.assertEqual(client.recv(32), b"immediate")
            route.delay(1)
            route._send_or_queue("from_exit", b"discard on cut", address, leg)
            route()
            clock.monotonic.return_value = 20.0
            route._release_due()
            state = route.snapshot()
            self.assertEqual(state["reply_queue"], {"pending": 0, "enqueued": 3, "released": 2,
                                                   "delayed_by_policy": 2, "discarded_on_cut": 1})
            self.assertEqual(state["legs"][0]["from_exit"], 3)
            self.assertEqual(state["request_queue"]["delayed_by_policy"], 1)
            self.assertEqual(state["legs"][0]["to_exit"], 1)

    def test_live_relay_can_cancel_delay_without_losing_or_reordering_replies(self):
        with ExitStack() as stack:
            server, client = [
                stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(2)
            ]
            server.bind((HOST, 0))
            server.settimeout(2)
            client.settimeout(2)
            port, route = stack.enter_context(_relay(server.getsockname()))
            client.sendto(b"request", (HOST, port))
            data, peer = server.recvfrom(32)
            self.assertEqual(data, b"request")
            route.delay(0.15)
            started = time.monotonic()
            server.sendto(b"A", peer)
            while route.snapshot()["reply_queue"]["enqueued"] == 0:
                if time.monotonic() - started > 2:
                    self.fail("relay did not enqueue server reply")
                time.sleep(0.002)
            route.delay(0)
            for payload in (b"B", b"C"):
                server.sendto(payload, peer)
            self.assertEqual(client.recv(32), b"A")
            self.assertGreaterEqual(time.monotonic() - started, 0.14)
            self.assertEqual([client.recv(32), client.recv(32)], [b"B", b"C"])
            state = route.snapshot()
            self.assertEqual(state["reply_queue"]["pending"], 0)
            self.assertEqual(state["reply_queue"]["discarded_on_cut"], 0)
            self.assertEqual(state["legs"][0]["from_exit"], 3)

            # Re-arm just the sending direction on the same running relay.
            route.delay(0.1, duration=1, direction="to_exit")
            started = time.monotonic()
            client.sendto(b"delayed request", (HOST, port))
            self.assertEqual(server.recvfrom(32)[0], b"delayed request")
            self.assertGreaterEqual(time.monotonic() - started, 0.09)
            before = route.snapshot()["reply_queue"]["delayed_by_policy"]
            server.sendto(b"unaffected reply", peer)
            self.assertEqual(client.recv(32), b"unaffected reply")
            state = route.snapshot()
            self.assertEqual(state["reply_queue"]["delayed_by_policy"], before)
            self.assertEqual(state["request_queue"]["delayed_by_policy"], 1)
