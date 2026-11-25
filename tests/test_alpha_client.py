"""Wire authentication, overload behavior and shutdown of the standalone client."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import queue
import secrets
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from lab.certs import make_cert
from lab.session_client import SessionClient, _tls_context
from lab.session_wire import GRANT_ALPN
from mist_client import _request_grant, _serve_application, serve
from mist_config import ClientProfile


class AlphaClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.directory = Path(tmp.name)
        make_cert(cls.directory)
        cls.foreign = cls.directory / "foreign"
        cls.foreign.mkdir()
        make_cert(cls.foreign)

    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.token = secrets.token_bytes(32)

    def grant_failure_log(self, error):
        app, peer = socket.socketpair()
        with (app, peer, patch("mist_client._request_grant", side_effect=error) as request,
              patch("mist_client.print") as output):
            _serve_application(app, 1, None, None, threading.Event())
            request.assert_called_once()
            output.assert_called_once()
        return output.call_args.args[0]

    def exchange(self, server_alpn, respond, *, identity=None, unavailable_primary=None):
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.num_tickets = 0
        identity = identity or self.directory
        server.load_cert_chain(identity / "server.crt", identity / "server.key")
        server.set_alpn_protocols([server_alpn])
        with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(1) as pool:
            ports = (listener.getsockname()[1], 1) if unavailable_primary is None else (
                unavailable_primary, listener.getsockname()[1])
            config = ClientProfile(self.directory, 0, self.key, *ports)
            grant = pool.submit(_request_grant, config, _tls_context(self.directory, [GRANT_ALPN]))
            listener.settimeout(5 if unavailable_primary is not None else 2)
            with listener.accept()[0] as raw:
                raw.settimeout(2)
                if identity == self.foreign:
                    with self.assertRaises(ssl.SSLError):
                        server.wrap_socket(raw, server_side=True)
                else:
                    with server.wrap_socket(raw, server_side=True) as peer:
                        respond(peer)
            return grant.result(timeout=2)

    def test_fragmented_grant_and_short_reply(self):
        def reply(peer, parts):
            with peer.makefile("rb") as incoming:
                self.assertEqual(incoming.read(32), self.key)
            for part in parts:
                peer.sendall(part)

        granted = self.exchange(GRANT_ALPN, lambda peer: reply(peer, [self.token[:1], self.token[1:]]))
        self.assertEqual(granted, (self.token, "A"))
        with patch("mist_client.socket.create_connection", wraps=socket.create_connection) as connect:
            with self.assertRaises(ConnectionError):
                self.exchange(GRANT_ALPN, lambda peer: reply(peer, [self.token[:-1]]))
            self.assertEqual(connect.call_count, 1, "a lost or denied grant cannot be retried")

    def test_cold_grant_uses_authenticated_b_after_refused_a(self):
        def reply(peer):
            self.assertEqual(peer.selected_alpn_protocol(), GRANT_ALPN)
            with peer.makefile("rb") as incoming:
                self.assertEqual(incoming.read(32), self.key)
            peer.sendall(self.token)

        with socket.socket() as unavailable, patch("mist_client.socket.create_connection",
                                                    wraps=socket.create_connection) as connect:
            unavailable.bind(("127.0.0.1", 0))  # reserve a TCP port without listening
            primary = unavailable.getsockname()[1]
            result = self.exchange(GRANT_ALPN, reply, unavailable_primary=primary)
            self.assertEqual(result, (self.token, "B"))
            self.assertEqual(connect.call_count, 2)
            self.assertEqual(connect.call_args_list[0].args[0], ("127.0.0.1", primary))

    def test_degraded_session_does_not_prepare_or_retry_an_unavailable_path(self):
        session = SessionClient((12345,), self.directory, self.token)
        with patch.object(session, "_connect_tls", side_effect=ConnectionRefusedError) as connect:
            with self.assertRaises(ConnectionRefusedError):
                session._run(None)  # no data may be read before a successful attachment
            self.assertEqual(connect.call_count, 1)
        state = session.snapshot()
        self.assertFalse(state["adaptive"])
        self.assertEqual(state["standby_control"]["prepare_attempts"], 0)
        self.assertEqual(state["failover_attempts"], 0)

    def test_alpn_required_before_sending_key(self):
        def no_credential(peer):
            self.assertIsNone(peer.selected_alpn_protocol())
            try:
                data = peer.recv(32)
            except (ConnectionAbortedError, ConnectionResetError):
                return  # Windows may report a reset after an unused TLS session.
            self.assertEqual(data, b"")

        with self.assertRaisesRegex(ssl.SSLError, "grant protocol") as rejected:
            self.exchange("other/1", no_credential)
        self.assertEqual(self.grant_failure_log(rejected.exception),
                         "session=1 event=terminal result=failed phase=grant reason=SSLError alpn=unsupported_grant_protocol")

    def test_unrelated_certificate_with_same_hostname_is_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError) as rejected:
            self.exchange(GRANT_ALPN, None, identity=self.foreign)
        self.assertIn(f"reason=SSLCertVerificationError verify_code={rejected.exception.verify_code}",
                      self.grant_failure_log(rejected.exception))

    def test_expiry_and_tls_alerts_log_only_sanitized_diagnostics(self):
        expired = ssl.SSLCertVerificationError(self.key.hex())
        expired.verify_code = 10
        self.assertEqual(self.grant_failure_log(expired),
                         "session=1 event=terminal result=failed phase=grant reason=SSLCertVerificationError "
                         "verify_code=10 certificate=expired")
        unsupported = ssl.SSLError(self.token.hex())
        unsupported.reason = "TLSV1_ALERT_NO_APPLICATION_PROTOCOL"
        self.assertEqual(self.grant_failure_log(unsupported),
                         "session=1 event=terminal result=failed phase=grant reason=SSLError alpn=unsupported_grant_protocol")

    def test_busy_listener_rejects_excess_and_stops_with_grant_pending(self):
        reports = []
        ready = queue.Queue()

        def report(line, **kwargs):
            reports.append(line)
            if line.startswith("READY client "):
                ready.put(int(line.rsplit(":", 1)[1]))

        stop = threading.Event()
        with (socket.create_server(("127.0.0.1", 0)) as entry, ThreadPoolExecutor(1) as pool,
              patch("mist_client.MAX_APPLICATIONS", 1), patch("mist_client.GRANT_TIMEOUT", 1.5),
              patch("mist_client.print", side_effect=report)):
            config = ClientProfile(self.directory, 0, self.key, entry.getsockname()[1], 1)
            server = pool.submit(serve, config, stop)
            entry.settimeout(3)
            try:
                addr = ("127.0.0.1", ready.get(timeout=2))
                with socket.create_connection(addr, 3) as first, entry.accept()[0] as grant_socket:
                    with socket.create_connection(addr, 3) as excess:
                        self.assertEqual(excess.recv(1), b"")
                    stop.set()
                    server.result(timeout=3)
                    self.assertEqual(first.recv(1), b"")
            finally:
                stop.set()
        self.assertIn("session=2 event=terminal result=rejected reason=capacity", reports)
        self.assertIn("session=1 event=terminal result=stopped", reports)
        self.assertTrue(all(self.key.hex() not in line for line in reports))


if __name__ == "__main__":
    unittest.main()
