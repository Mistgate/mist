from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import mist_access
import mist_exit
from mist_config import load_client, load_exit
from mist_init import initialize_exit, upgrade_exit
from mist_registry import initialize, issuing, list_profiles, load_keys, revoke


class RegistryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "keys #1.sqlite3"
        self.owner = bytes(range(32))
        initialize(self.path, "owner", self.owner)

    def test_digest_only_and_revocation_permanently_reserves_name(self):
        digest = hashlib.sha256(self.owner).digest()
        self.assertEqual(load_keys(self.path), frozenset([digest]))
        self.assertNotIn(self.owner, self.path.read_bytes())
        with self.assertRaises(FileExistsError):
            initialize(self.path, "reset", bytes(32))
        with self.assertRaisesRegex(ValueError, "already exists"):
            with issuing(self.path, "duplicate-key", self.owner):
                self.fail("reused credential was accepted")
        for _ in range(2):
            revoke(self.path, "owner")
        self.assertEqual(load_keys(self.path), frozenset())
        self.assertEqual(list_profiles(self.path), [("owner", False)])
        with self.assertRaisesRegex(ValueError, "already exists"):
            with issuing(self.path, "owner", bytes(32)):
                self.fail("revoked name was reused")
        with self.assertRaisesRegex(ValueError, "unknown"):
            revoke(self.path, "misspelling")

    def test_uncommitted_issue_never_observable_and_exception_rolls_back(self):
        before = load_keys(self.path)
        with self.assertRaises(RuntimeError):
            with issuing(self.path, "new", bytes(32)):
                self.assertEqual(load_keys(self.path), before)
                raise RuntimeError("interrupted before publication")
        self.assertEqual(list_profiles(self.path), [("owner", True)])
        self.assertEqual(load_keys(self.path), before)

    def test_invalid_missing_or_locked_registry_fails_closed(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("BEGIN EXCLUSIVE")
            with self.assertRaisesRegex(ValueError, "locked"):
                load_keys(self.path)
        finally:
            db.close()
        self.path.unlink()
        for action in (lambda: load_keys(self.path), lambda: revoke(self.path, "owner")):
            with self.assertRaises(ValueError):
                action()
            self.assertFalse(self.path.exists())
        self.path.write_bytes(b"corrupt file")
        with self.assertRaises(ValueError):
            load_keys(self.path)
        self.assertEqual(self.path.read_bytes(), b"corrupt file")


class AccessAdminTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.peer = self.root / "exit"
        self.peer.mkdir()
        self.owner = bytes(range(32))
        initialize_exit(self.peer, 17870, 18000, self.owner)
        self.config_path = self.peer / "mist.json"
        self.config = load_exit(self.config_path)
        for filename in ("server.crt", "carrier.crt", "server.key", "carrier.key"):
            (self.peer / filename).write_text(filename)
        for label, udp in (("a", 4433), ("b", 4434)):
            (self.peer / f"hysteria-{label}.json").write_text(json.dumps({
                "listen": f"0.0.0.0:{udp}", "auth": {"type": "password", "password": f"transport-{label}"},
                "tls": {"cert": "carrier.crt", "key": "carrier.key"},
                "acl": {"inline": ["direct(127.0.0.1, tcp/17870)", "reject(all)"]},
            }))

    def cli(self, verb, *opts):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = mist_access.main([verb, "--config", str(self.config_path), *map(str, opts)])
        return code, out.getvalue(), err.getvalue()

    def issue(self, name, directory):
        return mist_access.issue(self.config, name=name, output=self.root / directory, server="192.0.2.2")

    def test_cli_issue_list_revoke_and_packaged_material(self):
        out = self.root / "alice"
        rc, stdout, stderr = self.cli("issue", "--name", "alice", "--output", out, "--server", "192.0.2.9",
                                      "--listen-port", 16001, "--entry-a", 16002, "--entry-b", 16003)
        self.assertEqual(rc, 0, stderr)
        profile = load_client(out / "mist.json")
        self.assertNotIn(profile.access_key.hex(), stdout)
        self.assertNotEqual(profile.access_key, self.owner)
        self.assertIn(hashlib.sha256(profile.access_key).digest(), load_keys(self.config.registry))
        self.assertEqual((profile.listen_port, profile.entry_a, profile.entry_b), (16001, 16002, 16003))
        self.assertEqual({p.name for p in out.iterdir()},
                         {"mist.json", "server.crt", "carrier.crt", "hysteria-a.json", "hysteria-b.json"})
        for filename in ("server.crt", "carrier.crt"):
            self.assertEqual((out / filename).read_bytes(), (self.peer / filename).read_bytes())
        for label, udp, tcp in (("a", 4433, 16002), ("b", 4434, 16003)):
            carrier = json.loads((out / f"hysteria-{label}.json").read_text())
            self.assertEqual(carrier["server"], f"192.0.2.9:{udp}")
            self.assertEqual(carrier["auth"], f"transport-{label}")
            self.assertEqual(carrier["tcpForwarding"], [{"listen": f"127.0.0.1:{tcp}", "remote": "127.0.0.1:17870"}])
        for _ in range(2):
            self.assertEqual(self.cli("revoke", "--name", "alice")[0], 0)
        self.assertEqual(self.cli("list"), (0, "NAME\tSTATUS\nalice\trevoked\nowner\tenabled\n", ""))
        rc, _, stderr = self.cli("issue", "--name", "alice", "--output", self.root / "retry", "--server", "192.0.2.9")
        self.assertEqual(rc, 1)
        self.assertIn("already exists", stderr)
        self.assertFalse((self.root / "retry").exists())
        self.assertEqual(load_keys(self.config.registry), frozenset([hashlib.sha256(self.owner).digest()]))

    def test_publish_error_rolls_back_and_retry_succeeds(self):
        with patch("mist_access.os.fsync", side_effect=OSError("disk error")):
            with self.assertRaisesRegex(OSError, "disk error"):
                self.issue("alice", "alice")
        self.assertEqual(list(self.root.iterdir()), [self.peer])
        self.assertEqual(list_profiles(self.config.registry), [("owner", True)])
        self.issue("alice", "alice")
        self.assertTrue((self.root / "alice/mist.json").is_file())

    def test_issue_with_secondary_relay_address_and_json_result(self):
        out = self.root / "relay-client"
        opts = ("--name", "relay", "--output", out, "--server", "192.0.2.10", "--json")
        rc, stdout, stderr = self.cli("issue", *opts, "--server-b", "0.0.0.0")
        self.assertEqual((rc, json.loads(stdout)["error"], stderr), (1, "invalid_input", ""))
        self.assertFalse(out.exists())
        self.assertEqual(list_profiles(self.config.registry), [("owner", True)])
        rc, stdout, stderr = self.cli("issue", *opts, "--server-b", "192.0.2.20")
        self.assertEqual((rc, json.loads(stdout)["ok"], stderr), (0, True, ""))
        for label, dest in (("a", "192.0.2.10:4433"), ("b", "192.0.2.20:4434")):
            self.assertEqual(json.loads((out / f"hysteria-{label}.json").read_text())["server"], dest)

    def test_commit_error_after_publication_removes_only_issued_bundle(self):
        output = self.root / "alice"
        sentinel = self.root / "retain.txt"
        sentinel.write_bytes(b"unrelated file")
        connect = sqlite3.connect

        class FailedCommit(sqlite3.Connection):
            def commit(conn):
                self.assertTrue((output / "mist.json").is_file())
                raise sqlite3.OperationalError("synthetic commit failure")

        def connect_registry(database, **options):
            if database.endswith("?mode=rw"):
                options["factory"] = FailedCommit
            return connect(database, **options)

        with patch("mist_registry.sqlite3.connect", side_effect=connect_registry):
            with self.assertRaisesRegex(ValueError, "synthetic commit failure"):
                self.issue("alice", "alice")
        self.assertFalse(output.exists())
        self.assertEqual(sentinel.read_bytes(), b"unrelated file")
        self.assertEqual(list_profiles(self.config.registry), [("owner", True)])
        self.assertEqual(self.issue("alice", "alice"), output)

    def test_managed_start_and_upgrade_reject_unrestricted_carrier_before_use(self):
        carrier = self.peer / "hysteria-b.json"
        settings = json.loads(carrier.read_text())
        del settings["acl"]
        carrier.write_text(json.dumps(settings))
        errors = io.StringIO()
        with (patch("mist_exit.SharedExit") as listener, patch("mist_exit.carriers") as start_carriers,
              redirect_stderr(errors)):
            rc = mist_exit.main(["--config", str(self.config_path), "--hysteria", "unused"])
        self.assertEqual(rc, 1)
        self.assertIn("restrict carrier access", errors.getvalue())
        listener.assert_not_called()
        start_carriers.assert_not_called()

        self.config_path.write_text(json.dumps(dict(version=1, role="exit", listen_port=17870,
                                                   origin_port=18000, access_key=self.owner.hex())))
        output = self.root / "upgrade"
        with self.assertRaisesRegex(ValueError, "restrict carrier access"):
            upgrade_exit(self.config_path, output)
        self.assertFalse(output.exists())
        self.assertEqual(json.loads(carrier.read_text()), settings)

    def test_existing_directory_acl_and_legacy_config(self):
        directory = self.root / "existing"
        directory.mkdir()
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.issue("alice", "existing")
        self.assertEqual(list(directory.iterdir()), [])
        carrier_path = self.peer / "hysteria-b.json"
        carrier = json.loads(carrier_path.read_text())
        carrier["acl"]["inline"] = ["direct(all)"]
        carrier_path.write_text(json.dumps(carrier))
        with self.assertRaisesRegex(ValueError, "restrict"):
            self.issue("alice", "alice")
        self.assertFalse((self.root / "alice").exists())
        self.assertEqual(list_profiles(self.config.registry), [("owner", True)])
        self.config_path.write_text(json.dumps(dict(version=1, role="exit", listen_port=17870,
                                                   origin_port=18000, access_key=self.owner.hex())))
        rc, _, stderr = self.cli("revoke", "--name", "owner")
        self.assertEqual(rc, 1)
        self.assertIn("--upgrade-exit", stderr)
        self.assertEqual(list_profiles(self.config.registry), [("owner", True)])

    def test_concurrent_issues_same_name_or_output_only_publish_one_key(self):
        for requests in ((("alice", "one"), ("alice", "two")), (("bob", "three"), ("carol", "three"))):
            barrier = threading.Barrier(2)

            def attempt(request):
                barrier.wait(timeout=5)
                try:
                    self.issue(*request)
                    return True
                except (FileExistsError, ValueError):
                    return False

            with ThreadPoolExecutor(2) as pool:
                outcomes = list(pool.map(attempt, requests))
            self.assertCountEqual(outcomes, [True, False])
        bundles = [p for p in self.root.iterdir() if p != self.peer]
        self.assertEqual(len(bundles), 2)
        keys = [load_client(p / "mist.json").access_key for p in bundles]
        self.assertEqual(load_keys(self.config.registry), frozenset(hashlib.sha256(k).digest() for k in [*keys, self.owner]))

    def test_structured_errors_do_not_expose_paths_keys_or_partial_profiles(self):
        args = ("--name", "owner", "--server", "192.0.2.2", "--output")
        cases = [
            ("revoke", ("--name", "unknown"), "unknown_profile"),
            ("issue", (*args, self.root / "new"), "profile_exists"),
            ("issue", (*args, self.peer), "output_exists"),
            ("revoke", ("--name", "../invalid"), "invalid_input"),
        ]
        for operation, options, expected in cases:
            with self.subTest(error=expected):
                code, out, err = self.cli(operation, *options, "--json")
                self.assertEqual((code, err), (1, ""))
                self.assertEqual(json.loads(out), {"version": 1, "operation": operation, "ok": False, "error": expected})
        self.assertFalse((self.root / "new").exists())
        self.config.registry.unlink()
        code, out, err = self.cli("list", "--json")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(json.loads(out), {"version": 1, "operation": "list", "ok": False, "error": "storage_error"})


if __name__ == "__main__":
    unittest.main()
