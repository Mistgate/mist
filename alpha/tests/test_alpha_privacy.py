"""Check both credential layers and private profile handling."""
from contextlib import redirect_stderr
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest

from lab.certs import make_cert
from mist_config import ExitProfile, ProfileSecret, identity_guard, private_file, warn_expiry


class ProfileIsolation(unittest.TestCase):
    def test_password_is_specific_to_carrier_and_profile(self):
        a, b = ProfileSecret("aa" * 32), ProfileSecret("bb" * 32)
        owners = [sha256(bytes([i])).digest() for i in range(2)]
        codes = {entry.password(owner) for entry in (a, b) for owner in owners}
        self.assertEqual(len(codes), 4)
        self.assertTrue(all(len(password) == 64 for password in codes))
        self.assertNotIn(a.seed, repr(a))

    def test_exclusive_create_and_restricted_mode_before_first_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "secret"
            with private_file(p) as out:
                if os.name == "posix":
                    self.assertEqual(os.fstat(out.fileno()).st_mode & 0o077, 0)
                out.write(b"only")
            with self.assertRaises(FileExistsError):
                private_file(p)
            self.assertEqual(p.read_bytes(), b"only")

    def test_expiry_warns_before_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_cert(tmp, days=2, profile_ca=True)
            out = StringIO()
            with redirect_stderr(out):
                warn_expiry(Path(tmp), remaining=3600)
                self.assertEqual(out.getvalue(), "")
                warn_expiry(Path(tmp))
            self.assertIn("renew server.crt", out.getvalue())
            self.assertNotIn("PRIVATE", out.getvalue())

    def test_activation_cannot_overlap_live_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            cfg = ExitProfile(d, 1, None, 2, d / "registry")
            with identity_guard(cfg):
                with self.assertRaisesRegex(ValueError, "identity in use"):
                    with identity_guard(cfg):
                        self.fail("double activation")
            with identity_guard(cfg):
                pass
