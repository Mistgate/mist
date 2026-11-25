"""Provisioning uses one bounded TLS request and never selects the origin from the wire."""

from contextlib import ExitStack, contextmanager
import secrets
import select
import socket
import ssl
import tempfile
import time
import unittest

from lab.certs import make_cert
from lab.session_exit import HOST
from lab.session_wire import GRANT_ALPN, STREAM_ALPN, read_grant_secret, recv_msg, send_msg
from lab.shared_exit import SharedExit


class ExitGrantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = directory.name
        cert, _ = make_cert(cls.directory)
        cls.contexts = {}
        for protocol in (GRANT_ALPN, STREAM_ALPN):
            context = ssl.create_default_context(cafile=str(cert))
            context.set_alpn_protocols([protocol])
            cls.contexts[protocol] = context

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.key = secrets.token_bytes(32)
        self.origin = stack.enter_context(socket.create_server((HOST, 0)))
        self.origin.settimeout(2)
        self.exit = stack.enter_context(SharedExit(
            self.directory, max_sessions=1, access_key=self.key, origin_port=self.origin.getsockname()[1],
        ))

    @contextmanager
    def channel(self, protocol, server=None):
        port = (server or self.exit).port
        with socket.create_connection((HOST, port), 2) as raw:
            with self.contexts[protocol].wrap_socket(raw, server_hostname="localhost") as channel:
                yield channel

    def grant(self):
        with self.channel(GRANT_ALPN) as channel:
            self.assertEqual(channel.selected_alpn_protocol(), GRANT_ALPN)
            channel.sendall(self.key[:9])
            channel.sendall(self.key[9:])
            return read_grant_secret(channel, time.monotonic() + 2)

    def test_wrong_key_does_not_issue_or_dial(self):
        with self.channel(GRANT_ALPN) as channel:
            channel.sendall(bytes([self.key[0] ^ 1]) + self.key[1:])
            self.assertEqual(channel.recv(1), b"")
        self.assertEqual(self.exit.snapshot()["issued_sessions"], 0)
        self.assertFalse(select.select([self.origin], [], [], 0)[0])

    def test_only_stream_open_dials_and_grant_capacity_recovers_after_close(self):
        token = self.grant()
        self.assertFalse(select.select([self.origin], [], [], 0)[0])
        with self.channel(GRANT_ALPN) as channel:
            channel.sendall(self.key)
            self.assertEqual(channel.recv(1), b"")
        with self.channel(STREAM_ALPN) as stream:
            send_msg(stream, "O", 1, 0, 0, token)
            self.assertEqual(recv_msg(stream), ("K", 1, 0, 0, b""))
            with self.origin.accept()[0]:
                send_msg(stream, "C", 1, 0, 0)
                self.assertEqual(recv_msg(stream), ("C", 1, 0, 0, b""))
        deadline = time.monotonic() + 2
        while self.exit.snapshot()["issued_sessions"] and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertNotEqual(self.grant(), token)

    def test_legacy_listener_does_not_advertise_grants(self):
        with SharedExit(self.directory) as legacy:
            with self.channel(GRANT_ALPN, legacy) as channel:
                self.assertIsNone(channel.selected_alpn_protocol())
                channel.sendall(self.key)
                self.assertEqual(channel.recv(1), b"")
            self.assertEqual(legacy.snapshot()["issued_sessions"], 0)
