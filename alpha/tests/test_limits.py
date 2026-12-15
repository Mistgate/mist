"""Exercise resource limits with real loopback sockets and TLS handshakes."""

import secrets
import socket
import ssl
import tempfile
import unittest
from contextlib import ExitStack

from lab.certs import make_cert
from lab.session_exit import SessionExit
from lab.session_wire import recv_msg, send_msg


class ResourceLimitsTests(unittest.TestCase):
    def test_attachment_cap_channel_cap_and_idle_cleanup(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as sockets:
            cert, _ = make_cert(directory)
            tls = ssl.create_default_context(cafile=str(cert))
            origin = sockets.enter_context(socket.socket())
            origin.bind(("127.0.0.1", 0))
            origin.listen()
            origin.settimeout(3)
            token = secrets.token_bytes(32)
            with SessionExit(origin.getsockname()[1], directory, token, ttl=1) as session:
                address = ("127.0.0.1", session.port)

                def channel():
                    raw = sockets.enter_context(socket.create_connection(address, 1))
                    return sockets.enter_context(tls.wrap_socket(raw, server_hostname="localhost"))

                for op, epoch in (("O", 1), ("R", 2)):
                    active = channel()
                    send_msg(active, op, epoch, 0, 0, token)
                    self.assertEqual(recv_msg(active), ("K", epoch, 0, 0, b""))
                with self.assertRaises(ConnectionError):
                    third = channel()
                    send_msg(third, "R", 3, 0, 0, token)
                    recv_msg(third)
                self.assertEqual(session.snapshot()["attachments"], [1, 2])

                # Keep both attached paths and one idle TLS channel. The fourth
                # TCP socket withholds its ClientHello to occupy a handshake slot.
                channel()
                stalled = sockets.enter_context(socket.create_connection(address, 1))
                fifth = sockets.enter_context(socket.create_connection(address, 0.5))
                try:
                    self.assertEqual(fifth.recv(1), b"")
                except ConnectionResetError:
                    pass
                peer = sockets.enter_context(origin.accept()[0])
                peer.settimeout(3)
                self.assertEqual(peer.recv(1), b"")
                self.assertEqual(session.snapshot()["terminal_reason"], "ttl")
            # Context exit closes the handshake socket even when the client stays idle.
            self.assertEqual(stalled.recv(1), b"")
