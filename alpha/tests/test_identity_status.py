import argparse
from contextlib import redirect_stdout
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch

from lab.certs import make_cert
from mist_config import load_exit
from mist_identity import activate, main, prepare, status
from mist_init import create_profiles


class IdentityStatusTests(unittest.TestCase):
    def test_legacy_report_uses_only_public_files_and_distinguishes_expiries(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            config = directory / "mist.json"
            config.write_text(json.dumps(dict(version=1, role="exit", access_key="14" * 32,
                                              listen_port=17870, origin_port=18000)))
            cert, key = make_cert(directory, days=30, profile_ca=True)
            cert.rename(directory / "carrier.crt")
            key.unlink()
            _, key = make_cert(directory, days=1, profile_ca=True)
            key.unlink()
            now = time.time()
            out = io.StringIO()
            with redirect_stdout(out), patch("mist_identity.time.time", return_value=now + 2 * 86400):
                self.assertEqual(main(["status", "--config", str(config)]), 0)
            report = json.loads(out.getvalue())
            self.assertEqual(set(report), {"generation", "revision", "certificates"})
            self.assertEqual((report["generation"], report["revision"]), ("original", 0))
            self.assertNotIn("14" * 32, out.getvalue())
            self.assertEqual(set(report["certificates"]), {"server.crt", "carrier.crt"})
            for name, expected_status in (("server.crt", "expired"), ("carrier.crt", "valid")):
                entry = report["certificates"][name]
                self.assertEqual(set(entry), {"not_before_utc", "not_after_utc", "sha256_der", "status"})
                self.assertEqual(entry["status"], expected_status)
                der = ssl.PEM_cert_to_DER_cert((directory / name).read_text())
                self.assertEqual(entry["sha256_der"], hashlib.sha256(der).hexdigest())
                for field in ("not_before_utc", "not_after_utc"):
                    self.assertTrue(entry[field].endswith("Z"))
                    self.assertEqual(datetime.fromisoformat(entry[field]).utcoffset().total_seconds(), 0)
                self.assertLess(entry["not_before_utc"], entry["not_after_utc"])
            with patch("mist_identity.time.time", return_value=now - 86400):
                pending = status(load_exit(config))["certificates"]
            self.assertTrue(all(cert["status"] == "not_yet_valid" for cert in pending.values()))

    def test_switch_and_rollback_report_the_selected_public_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pair = create_profiles(argparse.Namespace(output=root / "profiles", server="127.0.0.1",
                                   listen_port=18080, exit_port=17870, origin_port=18000,
                                   entry_a=17871, entry_b=17872, udp_a=4433, udp_b=4434))
            config = load_exit(pair / "exit" / "mist.json")
            original = status(config)
            prepared = prepare(config, root / "public.zip")
            self.assertEqual(status(config), original)
            selection = activate(config, prepared["generation"])
            switched = status(config)
            self.assertEqual((switched["generation"], switched["revision"]), (prepared["generation"], 1))
            for name, cert in switched["certificates"].items():
                der = ssl.PEM_cert_to_DER_cert((Path(selection["directory"]) / name).read_text())
                self.assertEqual(cert["sha256_der"], hashlib.sha256(der).hexdigest())
                self.assertNotEqual(cert["sha256_der"], original["certificates"][name]["sha256_der"])
            activate(config, "original", rollback=True)
            self.assertEqual(status(config), {**original, "revision": 2})
