import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stdout
from dataclasses import replace
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from mist_access import issue
from mist_config import load_client, load_exit
import mist_identity as identity
from mist_init import create_profiles
from mist_registry import list_profiles, revoke


class IdentityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        profiles = create_profiles(argparse.Namespace(
            output=self.root / "profiles", server="127.0.0.1", listen_port=18080, exit_port=17870,
            origin_port=18000, entry_a=17871, entry_b=17872, udp_a=4433, udp_b=4434))
        self.exit = load_exit(profiles / "exit/mist.json")
        self.client = profiles / "client/mist.json"
        self.update = self.root / "public.zip"

    def test_cli_stages_public_only_preserves_secrets_and_issues_with_active_pins(self):
        client = load_client(self.client)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = identity.main(["prepare", "--config", str(self.exit.directory / "mist.json"),
                                "--output", str(self.update)])
        self.assertEqual(rc, 0)
        prepared = json.loads(stdout.getvalue())
        self.assertEqual(prepared["sha256"], sha256(self.update.read_bytes()).hexdigest())
        self.assertEqual(identity.active_directory(self.exit), self.exit.directory)
        generation = self.exit.directory / "identities" / prepared["generation"]
        self.assertFalse((generation / "access.sqlite3").exists())
        self.assertEqual(len({(p / f).read_bytes() for p in (generation, self.exit.directory)
                              for f in ("server.key", "carrier.key")}), 4)
        with ZipFile(self.update) as archive:
            self.assertEqual(archive.namelist(), list(identity.CERTIFICATES))
            for name in archive.namelist():
                self.assertEqual(archive.read(name), (generation / name).read_bytes())
                _, cert = identity._certificate_info(archive.read(name))
                lifetime = ssl.cert_time_to_seconds(cert["notAfter"]) - ssl.cert_time_to_seconds(cert["notBefore"])
                self.assertEqual(lifetime, 30 * 86400)
        self.assertNotIn(client.access_key.hex(), stdout.getvalue())
        self.assertNotIn(client.access_key.hex().encode(), self.update.read_bytes())
        if os.name == "posix":
            self.assertEqual(generation.stat().st_mode & 0o077, 0)
            self.assertTrue(all(f.stat().st_mode & 0o077 == 0 for f in generation.iterdir()))

        # Revocation made after preparation must still be authoritative after cutover.
        revoke(self.exit.registry, "owner")
        fresh = self.root / "fresh"
        identity.refresh(self.client, self.update, prepared["sha256"].upper(), fresh)
        self.assertEqual(set(p.name for p in fresh.iterdir()), set(p.name for p in client.directory.iterdir()))
        for f in ("mist.json", "hysteria-a.json", "hysteria-b.json"):
            self.assertEqual((fresh / f).read_bytes(), (client.directory / f).read_bytes())
        switched = identity.activate(self.exit, prepared["generation"])
        self.assertEqual(switched, {"generation": prepared["generation"], "revision": 1, "directory": str(generation)})
        self.assertEqual(identity.activate(self.exit, prepared["generation"]), switched)
        issued = issue(self.exit, name="alice", output=self.root / "alice", server="192.0.2.1")
        for f in identity.CERTIFICATES:
            self.assertEqual((fresh / f).read_bytes(), (generation / f).read_bytes())
            self.assertEqual((issued / f).read_bytes(), (generation / f).read_bytes())
            self.assertNotEqual((fresh / f).read_bytes(), (client.directory / f).read_bytes())
        self.assertEqual(list_profiles(self.exit.registry), [("alice", True), ("owner", False)])
        identity.activate(self.exit, identity.ORIGINAL, rollback=True)
        self.assertEqual(identity.active_directory(self.exit), self.exit.directory)
        self.assertEqual(list_profiles(self.exit.registry), [("alice", True), ("owner", False)])

    def test_stale_concurrent_activations_and_rollback_to_same_id(self):
        siblings = [identity.prepare(self.exit, self.root / f"{n}.zip")["generation"] for n in range(2)]
        barrier = threading.Barrier(2)

        def activate_sibling(generation):
            barrier.wait(timeout=5)
            try:
                return identity.activate(self.exit, generation)["generation"]
            except ValueError as exc:
                self.assertIn("stale generation", str(exc))
                return None

        with ThreadPoolExecutor(2) as workers:
            results = list(workers.map(activate_sibling, siblings))
        self.assertEqual(results.count(None), 1)
        current = identity.active_directory(self.exit).name
        self.assertIn(current, siblings)
        with self.assertRaisesRegex(ValueError, "stale generation"):
            identity.activate(self.exit, identity.ORIGINAL)
        newer = identity.prepare(self.exit, self.update)["generation"]
        identity.activate(self.exit, newer)
        with self.assertRaisesRegex(ValueError, "immediate parent"):
            identity.activate(self.exit, identity.ORIGINAL, rollback=True)
        identity.activate(self.exit, current, rollback=True)
        restored = identity.activate(self.exit, identity.ORIGINAL, rollback=True)
        self.assertEqual(restored["revision"], 4)
        for stale in siblings:
            with self.assertRaisesRegex(ValueError, "stale generation"):
                identity.activate(self.exit, stale)

    def test_broken_private_key_cannot_activate_and_lost_selection_fails_closed(self):
        generation = identity.prepare(self.exit, self.update)["generation"]
        directory = self.exit.directory / "identities" / generation
        (directory / "carrier.key").write_bytes((directory / "server.key").read_bytes())
        with self.assertRaises(ssl.SSLError):
            identity.activate(self.exit, generation)
        self.assertEqual(identity.active_directory(self.exit), self.exit.directory)
        with closing(sqlite3.connect(self.exit.registry)) as db:
            db.execute("DELETE FROM active_identity")
            db.commit()
            with self.assertRaisesRegex(ValueError, "invalid active identity"):
                identity.active_directory(self.exit)
            db.execute("DROP TABLE active_identity")
            db.commit()
            with self.assertRaisesRegex(ValueError, "selection missing"):
                identity.active_directory(self.exit)
        self.assertEqual(identity.active_directory(replace(self.exit, registry=None)), self.exit.directory)

    def test_only_exact_bounded_public_certificates_with_an_authenticated_digest(self):
        prepared = identity.prepare(self.exit, self.update)
        certs = {name: (self.exit.directory / name).read_bytes() for name in identity.CERTIFICATES}
        output = self.root / "refreshed"
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            identity.refresh(self.client, self.update, "0" * 64, output)
        with patch("mist_identity.time.time", return_value=time.time() + 31 * 86400):
            with self.assertRaisesRegex(ValueError, "validity period"):
                identity.refresh(self.client, self.update, prepared["sha256"], output)
        extra = io.BytesIO()
        with ZipFile(extra, "w") as archive:
            for name, data in certs.items():
                archive.writestr(name, data)
            archive.writestr("../mist.json", b"{}")
        secret = (self.exit.directory / "server.key").read_bytes()
        invalid = (b"invalid", extra.getvalue(), self.update.read_bytes() + b"SECRET",
                   bytes(identity.MAX_UPDATE + 1),
                   identity._archive({**certs, "carrier.crt": certs["server.crt"]}),
                   identity._archive({**certs, "server.crt": certs["server.crt"] + secret}),
                   identity._archive({**certs, "carrier.crt": secret}))
        for i, data in enumerate(invalid):
            with self.subTest(i=i):
                bad = self.root / "bad.zip"
                bad.write_bytes(data)
                with self.assertRaises((OSError, ValueError)):
                    identity.refresh(self.client, bad, sha256(data).hexdigest(), output)
                self.assertFalse(output.exists())

    def test_publication_failure_cleans_owned_files_and_preserves_originals(self):
        sync = identity._sync_directory

        def late_failure(path):
            if path == self.root:
                raise OSError("late fsync")
            return sync(path)

        with patch("mist_identity._sync_directory", side_effect=late_failure):
            with self.assertRaisesRegex(OSError, "late fsync"):
                identity.prepare(self.exit, self.update)
        self.assertFalse(self.update.exists())
        self.assertEqual(list((self.exit.directory / "identities").iterdir()), [])
        prepared = identity.prepare(self.exit, self.update)
        output = self.root / "fresh"
        with patch("mist_identity._sync_directory", side_effect=late_failure):
            with self.assertRaisesRegex(OSError, "late fsync"):
                identity.refresh(self.client, self.update, prepared["sha256"], output)
        self.assertFalse(output.exists())
        self.assertTrue(self.client.exists())
        with self.assertRaisesRegex(ValueError, "outside"):
            identity.prepare(self.exit, self.exit.directory / "collision")
        with self.assertRaisesRegex(ValueError, "outside"):
            identity.refresh(self.client, self.update, prepared["sha256"], self.client.parent / "collision")
        output.mkdir()
        with self.assertRaisesRegex(ValueError, "already exists"):
            identity.refresh(self.client, self.update, prepared["sha256"], output)
        self.assertEqual(list(output.iterdir()), [])

    def test_source_mist_config_and_forwarding_must_agree(self):
        prepared = identity.prepare(self.exit, self.update)
        cfg_path = self.client.parent / "hysteria-a.json"
        carrier = json.loads(cfg_path.read_text())
        for modified in ({**carrier, "tls": {"insecure": True}},
                         {**carrier, "tcpForwarding": [{"listen": "127.0.0.1:1", "remote": "127.0.0.1:17870"}]}):
            cfg_path.write_text(json.dumps(modified))
            with self.assertRaisesRegex(ValueError, "invalid client carrier"):
                identity.refresh(self.client, self.update, prepared["sha256"], self.root / "bad")
            self.assertFalse((self.root / "bad").exists())
