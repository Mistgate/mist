"""Exercise terminal failures through the application's TCP socket, using only loopback."""

from contextlib import ExitStack
import secrets
import select
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from lab.certs import make_cert
from lab.session_client import SessionClient
from lab.session_exit import SessionExit


HOST = "127.0.0.1"
REQUEST = b"GET /fixture HTTP/1.1\r\nHost: localhost\r\n\r\n"
PREFIX = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello"


def silent_after_cut(listener, exit_port, cut, stop):
    """Forward A's TLS bytes normally, then discard them in both directions."""
    with listener.accept()[0] as front, socket.create_connection((HOST, exit_port), 3) as back:
        while not stop.is_set():
            readable, _, _ = select.select([front, back], [], [], 0.05)
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                if not cut.is_set():
                    destination = back if source is front else front
                    destination.sendall(data)


class TerminalSessionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = self.stack.enter_context(tempfile.TemporaryDirectory())
        make_cert(self.directory)
        self.token = secrets.token_bytes(32)
        self.service = self.listen()

    def listen(self):
        sock = self.stack.enter_context(socket.create_server((HOST, 0)))
        sock.settimeout(5)
        return sock

    def new_exit(self):
        return SessionExit(self.service.getsockname()[1], self.directory, self.token)

    def start_download(self, a, b):
        # A fresh dial on B makes an actual failed TLS handshake or rejected RESUME observable.
        client = self.stack.enter_context(SessionClient((a, b), self.directory, self.token, standby="cold"))
        app = self.stack.enter_context(socket.create_connection((HOST, client.port), 5))
        self.reader = self.stack.enter_context(app.makefile("rb"))
        app.sendall(REQUEST)
        origin = self.stack.enter_context(self.service.accept()[0])
        origin.settimeout(5)
        with origin.makefile("rb") as incoming:
            self.assertEqual(incoming.read(len(REQUEST)), REQUEST)
        origin.sendall(PREFIX)
        self.assertEqual(self.reader.read(len(PREFIX)), PREFIX)
        return client

    def assert_download_terminated(self, client):
        # A timeout means the stream hung. Only EOF or a transport close ends the download.
        try:
            self.assertEqual(self.reader.read(1), b"", "unexpected byte after the incomplete response")
        except (ConnectionResetError, ConnectionAbortedError):
            pass
        self.assertEqual(client.snapshot()["failover_attempts"], 1)
        self.assertEqual(client.snapshot()["epoch"], 1)
        self.assertFalse(select.select([self.service], [], [], 0)[0], "unexpected second origin connection")

    def test_both_silent_paths_end_a_partial_download(self):
        owner = self.stack.enter_context(self.new_exit())
        a, b = self.listen(), self.listen()
        cut, stop = threading.Event(), threading.Event()
        relay = threading.Thread(target=silent_after_cut, args=(a, owner.port, cut, stop))
        relay.start()
        self.stack.callback(relay.join, 5)
        self.stack.callback(stop.set)
        client = self.start_download(a.getsockname()[1], b.getsockname()[1])
        cut.set()
        # B accepts the new connection but never answers its TLS handshake.
        with b.accept()[0] as silent_b:
            silent_b.settimeout(5)
            self.assertTrue(silent_b.recv(4096))
            self.assert_download_terminated(client)
        self.assertEqual(owner.snapshot()["attachments"], [1])
        self.assertEqual(owner.snapshot()["up_bytes"], len(REQUEST))

    def test_replacement_exit_rejects_resume_and_does_not_redial_origin(self):
        fresh = self.stack.enter_context(self.new_exit())
        # B reaches an empty instance with the same certificate, token and origin address.
        # Observe its real attachment handler to distinguish rejection from a failed dial.
        with patch.object(fresh, "attach", wraps=fresh.attach) as attach:
            with self.new_exit() as original:
                client = self.start_download(original.port, fresh.port)
            self.assert_download_terminated(client)
            operations = [call.args[1][0] for call in attach.call_args_list]
            self.assertTrue(operations, "replacement never received the resume request")
            self.assertEqual(set(operations), {"T"})
            self.assertEqual(fresh.snapshot()["attachments"], [])
            self.assertEqual(fresh.snapshot()["up_bytes"], 0)
