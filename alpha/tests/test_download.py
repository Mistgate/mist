import socket
import tempfile
import threading
import unittest
from pathlib import Path

from lab.download import DEFAULT_SIZE, FileOrigin, REQUEST, _headers, download


class FileDownloadTests(unittest.TestCase):
    def test_disk_to_disk_transfer_of_the_known_fixture(self):
        with tempfile.TemporaryDirectory() as tmp, FileOrigin(tmp, DEFAULT_SIZE) as origin:
            result = download(origin.port, Path(tmp) / "received", DEFAULT_SIZE, DEFAULT_SIZE // 4, 3, lambda: None)
            self.assertEqual(origin.sha256, "9235d415c5162eb6ab8f40a8b58762e3d01f97b711afa37a939609e15c48ae10")
            self.assertEqual(result["sha256"], origin.sha256)
            self.assertEqual(result["bytes_at_event"], 1024 * 1024)
            self.assertEqual(result["bytes_received"], DEFAULT_SIZE)
            self.assertTrue(result["eof"])
            self.assertIsNone(result["error"])
            self.assertIsNotNone(result["largest_read_gap_after_event_ms"])
            self.assertEqual(len(origin.snapshot()), 1)

    def test_an_extra_or_missing_byte_fails_even_with_valid_headers(self):
        for body in (b"123", b"12345"):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as tmp, socket.create_server(("127.0.0.1", 0)) as server:
                server.settimeout(3)

                def respond():
                    with server.accept()[0] as channel, channel.makefile("rb") as reader:
                        channel.settimeout(3)
                        if reader.read(len(REQUEST)) == REQUEST:
                            channel.sendall(_headers(4) + body)

                thread = threading.Thread(target=respond)
                thread.start()
                try:
                    result = download(server.getsockname()[1], Path(tmp) / "received", 4, 2, 3, lambda: None)
                finally:
                    thread.join()
                self.assertTrue(result["error"])
                self.assertFalse(result["eof"])
