"""Exercise the real client with a deterministic loss of path A's data reply."""

from contextlib import ExitStack
import secrets
import select
import socket
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch

from lab.certs import make_cert
from lab.session_client import SessionClient
from lab.session_exit import SessionExit
from lab.session_wire import MAX_DATA, recv_msg, send_msg


class SessionClientTests(unittest.TestCase):
    def test_failed_owner_write_resumes_on_prepared_tls_channel(self):
        with ExitStack() as stack:
            directory = stack.enter_context(tempfile.TemporaryDirectory())
            make_cert(directory)
            token = secrets.token_bytes(32)
            listener = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            listener.settimeout(3)
            exit_ = stack.enter_context(SessionExit(listener.getsockname()[1], directory, token))
            failures = []

            def write(channel, op, epoch, pos, ack, data=b""):
                if epoch == 1 and op == "D" and data:
                    # Make the actual SSL write on this client's worker fail before
                    # delivering any request bytes. Its prepared B socket stays open.
                    socket.socket.shutdown(channel, socket.SHUT_WR)
                    try:
                        send_msg(channel, op, epoch, pos, ack, data)
                    except OSError as exc:
                        failures.append(type(exc).__name__)
                        raise
                    self.fail("write succeeded after local TCP write shutdown")
                return send_msg(channel, op, epoch, pos, ack, data)

            stack.enter_context(patch("lab.session_client.send_msg", new=write))
            client = stack.enter_context(SessionClient((exit_.port, exit_.port), directory, token))
            app = stack.enter_context(socket.create_connection(("127.0.0.1", client.port), 3))
            origin = stack.enter_context(listener.accept()[0])
            origin.settimeout(3)
            deadline = time.monotonic() + 3
            while not client.snapshot()["standby_control"]["ready"] and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(client.snapshot()["standby_control"]["ready"])
            app.sendall(b"once")
            app.shutdown(socket.SHUT_WR)
            origin_in = stack.enter_context(origin.makefile("rb"))
            self.assertEqual(origin_in.read(), b"once")
            origin.sendall(b"R")
            self.assertEqual(app.recv(1), b"R")
            self.assertEqual(len(failures), 1)
            snapshot = client.snapshot()
            self.assertEqual(snapshot["epoch"], 2)
            self.assertEqual(snapshot["standby_control"]["warm_resumes"], 1)
            self.assertEqual(exit_.snapshot()["attachments"], [1, 2])
            self.assertFalse(select.select([listener], [], [], 0)[0], "second origin connection")

    def test_idle_app_receives_server_first_and_drains_more_than_one_window(self):
        with ExitStack() as stack:
            directory = stack.enter_context(tempfile.TemporaryDirectory())
            make_cert(directory)
            token = secrets.token_bytes(32)
            listener = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            listener.settimeout(3)
            exit_ = stack.enter_context(SessionExit(listener.getsockname()[1], directory, token))
            # The app sends nothing, and its read must complete well before a
            # liveness heartbeat could discover the origin's greeting.
            stack.enter_context(patch("lab.session_client._HEARTBEAT", 30))
            client = stack.enter_context(SessionClient((exit_.port, exit_.port), directory, token))
            app = stack.enter_context(socket.create_connection(("127.0.0.1", client.port), 3))
            app_in = stack.enter_context(app.makefile("rb"))
            origin = stack.enter_context(listener.accept()[0])
            payload = b"hello from the server" * (MAX_DATA // 10)
            origin.sendall(payload)
            self.assertEqual(app_in.read(len(payload)), payload)
            self.assertEqual(client.snapshot()["upstream_acked"], 0)
            self.assertEqual(client.snapshot()["epoch"], 1)

    def test_resume_with_an_unacknowledged_application_write(self):
        with ExitStack() as stack:
            directory = stack.enter_context(tempfile.TemporaryDirectory())
            cert, key = make_cert(directory)
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(cert, key)
            client_tls = ssl.create_default_context(cafile=str(cert))
            token = secrets.token_bytes(32)

            origin_listener = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            entry_a = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            origin_listener.settimeout(3)
            entry_a.settimeout(3)
            exit_ = stack.enter_context(SessionExit(origin_listener.getsockname()[1], directory, token))
            ports = (entry_a.getsockname()[1], exit_.port)
            client = stack.enter_context(SessionClient(ports, directory, token, path_timeout=3))
            app = stack.enter_context(socket.create_connection(("127.0.0.1", client.port), 3))
            app_in = stack.enter_context(app.makefile("rb"))
            first = b"A"  # One byte ensures exactly one application read before the fault.
            app.sendall(first)

            # A test relay terminates TLS on A only, so it can cut one exact response.
            raw = stack.enter_context(entry_a.accept()[0])
            raw.settimeout(3)
            front = stack.enter_context(server_tls.wrap_socket(raw, server_side=True))
            raw = stack.enter_context(socket.create_connection(("127.0.0.1", exit_.port), 3))
            back = stack.enter_context(client_tls.wrap_socket(raw, server_hostname="localhost"))
            send_msg(back, *recv_msg(front))  # OPEN
            send_msg(front, *recv_msg(back))  # OPEN acknowledgement
            origin = stack.enter_context(origin_listener.accept()[0])
            origin.settimeout(3)
            origin_in = stack.enter_context(origin.makefile("rb"))

            greeting = b"server greeting\n"
            origin.sendall(greeting)
            upstream = recv_msg(front)
            self.assertEqual(upstream, ("D", 1, 0, 0, first))
            send_msg(back, *upstream)
            lost = recv_msg(back)
            if lost[0] == "N":
                # An exit notification may cross the upstream request; it is
                # not the D acknowledgement the relay is trying to drop.
                send_msg(front, *lost)
                lost = recv_msg(back)
            self.assertEqual((lost[0], lost[1], lost[3]), ("D", 1, len(first)))
            self.assertEqual(origin_in.read(len(first)), first)
            self.assertEqual(client.snapshot()["upstream_acked"], 0)
            # The real exit wrote the request. Drop the acknowledgement before the client sees it.
            front.close()
            back.close()

            origin.sendall(first)
            self.assertEqual(app_in.read(len(greeting + first)), greeting + first)
            marker = b"fresh second request"
            app.sendall(marker)
            self.assertEqual(origin_in.read(len(marker)), marker, "duplicate upstream write on B")
            origin.sendall(marker)
            self.assertEqual(app_in.read(len(marker)), marker)
            attached = [e for e in client.snapshot()["events"] if e["event"] == "attached"]
            self.assertEqual([(e["epoch"], e["upstream_acked"]) for e in attached],
                             [(1, 0), (2, len(first))])
            self.assertEqual(exit_.snapshot()["attachments"], [1, 2])
            self.assertFalse(select.select([origin_listener], [], [], 0)[0], "second origin accept pending")
