"""Exercise the reusable session lifecycle and listener hooks through real TLS."""

from contextlib import ExitStack
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
import threading
import unittest

from lab.certs import make_cert
from lab.session_exit import SessionExit, _Listener, server_tls
from lab.session_wire import FrameError, STREAM_ALPN, recv_msg, send_msg


class _ObservedListener(_Listener):
    def __init__(self, tls, session):
        self.acquired = []
        self.released = []
        self.released_event = threading.Event()
        self.refuse_acquisition = False
        super().__init__(tls, session, max_channels=2)

    def acquire_session(self, channel, frame):
        self.acquired.append((frame[0], channel.selected_alpn_protocol()))
        if self.refuse_acquisition:
            raise FrameError("fixture rejected session lookup")
        return super().acquire_session(channel, frame)

    def release_session(self, channel, session):
        # A registry is allowed to take its own lock here. The session lock must be released first.
        if not session.lock.acquire(timeout=1):
            raise AssertionError("release hook called while session lock is held")
        session.lock.release()
        self.released.append(session.snapshot()["epoch"])
        self.released_event.set()


class SharedStateHooksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = Path(directory.name)
        cls.cert, _ = make_cert(cls.directory)

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.token = secrets.token_bytes(32)
        self.origin_listener = self.stack.enter_context(socket.create_server(("127.0.0.1", 0)))
        self.origin_listener.settimeout(2)
        self.state = SessionExit(self.origin_listener.getsockname()[1], self.directory, self.token)
        self.state.start_state()
        self.stack.callback(self.state.close_state)
        self.listener = _ObservedListener(server_tls(self.directory), self.state)
        self.worker = threading.Thread(target=self.listener.serve_forever, kwargs={"poll_interval": 0.01})
        self.stack.callback(self.close_listener)
        self.worker.start()

    def close_listener(self):
        self.listener.interrupt_reads()
        self.listener.shutdown()
        self.worker.join(2)
        self.listener.server_close()
        self.listener.session = None

    def channel(self):
        tls = ssl.create_default_context(cafile=str(self.cert))
        tls.set_alpn_protocols([STREAM_ALPN])
        raw = self.stack.enter_context(
            socket.create_connection(("127.0.0.1", self.listener.server_address[1]), 2)
        )
        return self.stack.enter_context(tls.wrap_socket(raw, server_hostname="localhost"))

    def test_separate_state_lifecycle_and_release_after_normal_close(self):
        self.assertFalse(hasattr(self.state, "_listener"))
        self.assertFalse(hasattr(self.state, "_thread"))
        channel = self.channel()
        send_msg(channel, "O", 1, 0, 0, self.token)
        self.assertEqual(recv_msg(channel), ("K", 1, 0, 0, b""))
        self.stack.enter_context(self.origin_listener.accept()[0])
        send_msg(channel, "C", 1, 0, 0)
        self.assertEqual(recv_msg(channel), ("C", 1, 0, 0, b""))
        self.assertTrue(self.listener.released_event.wait(2))
        self.assertEqual(self.listener.acquired, [("O", STREAM_ALPN)])
        self.assertEqual(self.listener.released, [1])
        self.stack.close()
        self.assertEqual(self.state.wake_reader.fileno(), -1)
        self.assertEqual(self.state._wake_writer.fileno(), -1)
        self.state.close_state()
        self.assertEqual(self.state.snapshot()["terminal_reason"], "client_close")

    def test_invalid_attachment_still_releases_acquired_state(self):
        channel = self.channel()
        send_msg(channel, "O", 1, 0, 0, bytes([self.token[0] ^ 1]) + self.token[1:])
        with self.assertRaises((ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError)):
            recv_msg(channel)
        self.assertTrue(self.listener.released_event.wait(2))
        self.assertEqual(self.listener.released, [0])
        self.assertEqual(self.state.snapshot()["attachments"], [])

    def test_failed_acquisition_does_not_release_an_unacquired_state(self):
        self.listener.refuse_acquisition = True
        channel = self.channel()
        send_msg(channel, "O", 1, 0, 0, self.token)
        with self.assertRaises((ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError)):
            recv_msg(channel)
        self.assertEqual(self.listener.acquired, [("O", STREAM_ALPN)])
        self.assertEqual(self.listener.released, [])
        self.assertEqual(self.state.snapshot()["attachments"], [])


if __name__ == "__main__":
    unittest.main()
