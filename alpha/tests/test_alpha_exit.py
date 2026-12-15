"""Provisioning uses one bounded TLS request and never selects the origin from the wire."""

from contextlib import ExitStack, contextmanager, redirect_stderr
import hashlib
import io
from pathlib import Path
import secrets
import select
import socket
import ssl
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

from lab.certs import make_cert
from lab.session_exit import HOST
from lab.session_wire import GRANT_ALPN, STREAM_ALPN, read_grant_secret, recv_msg, send_msg
from lab.shared_exit import SharedExit
from mist_carriers import CarrierPaths, available_paths, carriers
from mist_exit import _reload_registry
from mist_registry import initialize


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


class RegistryReloadTests(unittest.TestCase):
    def test_unreadable_and_corrupt_snapshots_disable_all_until_recovery(self):
        server = Mock(spec=SharedExit)
        key = secrets.token_bytes(32)
        enabled = frozenset((hashlib.sha256(key).digest(),))
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temp, redirect_stderr(errors):
            path = Path(temp) / "registry.sqlite3"
            backup = path.with_suffix(".backup")
            initialize(path, "first", key)
            self.assertTrue(_reload_registry(server, path, True))
            path.rename(backup)
            self.assertFalse(_reload_registry(server, path, True))
            path.write_bytes(b"invalid registry")
            self.assertFalse(_reload_registry(server, path, False))
            backup.replace(path)
            self.assertTrue(_reload_registry(server, path, False))
        self.assertEqual(server.replace_allowed_keys.call_args_list,
                         [call(enabled), call(frozenset()), call(frozenset()), call(enabled)])
        self.assertEqual(len(errors.getvalue().splitlines()), 2)
        self.assertNotIn(key.hex(), errors.getvalue())


class CarrierSupervisionTests(unittest.TestCase):
    def test_external_carriers_leave_path_selection_to_client(self):
        with carriers(None, Path(), "client") as paths:
            self.assertEqual(available_paths(paths), ("A", "B"))

    def test_lost_process_reported_once_the_other_path_remains_live(self):
        for mode in ("client", "server"):
            with self.subTest(mode), redirect_stderr(io.StringIO()) as events:
                a, b = Mock(), Mock()
                a.poll.return_value = b.poll.return_value = None
                paths = CarrierPaths(mode, {"A": a, "B": b})
                self.assertEqual(available_paths(paths), ("A", "B"))
                a.poll.return_value = 0  # an unexpected clean exit counts as loss too
                self.assertEqual(available_paths(paths), ("B",))
                self.assertEqual(available_paths(paths), ("B",))
                self.assertEqual(events.getvalue().count("unavailable=A"), 1)
                b.poll.return_value = 2
                with self.assertRaisesRegex(RuntimeError, f"all managed Hysteria {mode}"):
                    available_paths(paths)
                self.assertEqual(events.getvalue().count("unavailable=B"), 1)

    def test_carrier_context_reaps_children_after_failure(self):
        a, b = Mock(pid=1), Mock(pid=2)
        for child in (a, b):
            child.poll.return_value = None
            child.stdout = io.BytesIO(b"server up and running\n")
        with (tempfile.TemporaryDirectory() as root,
              patch("mist_carriers.subprocess.Popen", side_effect=[a, b]),
              patch("mist_carriers.print")):
            directory = Path(root)
            for name in ("hysteria-a.json", "hysteria-b.json"):
                (directory / name).touch()
            with self.assertRaisesRegex(RuntimeError, "all managed Hysteria"):
                with carriers(sys.executable, directory, "server") as paths:
                    a.poll.return_value = 1
                    b.poll.return_value = 2
                    available_paths(paths)
        for child in (a, b):
            child.wait.assert_called_once_with(timeout=3)
            self.assertTrue(child.stdout.closed)
