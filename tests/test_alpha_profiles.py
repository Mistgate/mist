import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from mist_config import load_client, load_exit
from mist_init import create_profiles, upgrade_exit
from mist_registry import load_keys


class AlphaProfiles(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.args = argparse.Namespace(output=self.base / "profiles", server="127.0.0.1",
                                       listen_port=18080, exit_port=17870, origin_port=18000,
                                       entry_a=17871, entry_b=17872, udp_a=4433, udp_b=4434)

    def test_matched_profiles_and_distinct_trust_material(self):
        pair = create_profiles(self.args)
        client = load_client(pair / "client/mist.json")
        peer = load_exit(pair / "exit/mist.json")
        self.assertIsNone(peer.access_key)
        self.assertEqual(load_keys(peer.registry), {hashlib.sha256(client.access_key).digest()})
        self.assertEqual(len(client.access_key), 32)
        self.assertEqual(set(p.name for p in client.directory.iterdir()),
                         {"mist.json", "carrier.crt", "server.crt", "hysteria-a.json", "hysteria-b.json"})
        for cert in ("server.crt", "carrier.crt"):
            self.assertEqual((client.directory / cert).read_bytes(), (peer.directory / cert).read_bytes())
        self.assertNotEqual((peer.directory / "carrier.key").read_bytes(), (peer.directory / "server.key").read_bytes())
        for label in ("a", "b"):
            cfg = json.loads((peer.directory / f"hysteria-{label}.json").read_text())
            self.assertEqual(cfg["acl"]["inline"], [f"direct(127.0.0.1, tcp/{peer.listen_port})", "reject(all)"])
            udp = self.args.udp_a if label == "a" else self.args.udp_b
            client_cfg = json.loads((client.directory / f"hysteria-{label}.json").read_text())
            self.assertEqual(client_cfg["server"], cfg["listen"])
            self.assertEqual(cfg["listen"], f"127.0.0.1:{udp}")

    def test_separate_b_destination_preserves_local_exit_binds_and_acl(self):
        self.args.server_b = "224.0.0.1"
        with self.assertRaisesRegex(ValueError, "server-b"):
            create_profiles(self.args)
        self.assertFalse(self.args.output.exists())
        self.args.server_b = "192.0.2.9"
        pair = create_profiles(self.args)
        for label, address, udp in (("a", "127.0.0.1", self.args.udp_a), ("b", "192.0.2.9", self.args.udp_b)):
            name = f"hysteria-{label}.json"
            self.assertEqual(json.loads((pair / "client" / name).read_text())["server"], f"{address}:{udp}")
            server = json.loads((pair / "exit" / name).read_text())
            self.assertEqual(server["listen"], f"127.0.0.1:{udp}")
            self.assertEqual(server["acl"]["inline"], [f"direct(127.0.0.1, tcp/{self.args.exit_port})", "reject(all)"])

    def test_existing_profiles_survive_and_failed_init_leaves_no_partial_pair(self):
        with patch("mist_init.make_cert", side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):
                create_profiles(self.args)
        self.assertEqual(list(self.base.iterdir()), [])
        self.args.output.mkdir()
        sentinel = self.args.output / "keep"
        sentinel.write_bytes(b"existing")
        with self.assertRaisesRegex(ValueError, "already exists"):
            create_profiles(self.args)
        self.assertEqual(sentinel.read_bytes(), b"existing")

    def test_upgrade_preserves_legacy_client_identity_and_original_exit(self):
        pair = create_profiles(self.args)
        client = load_client(pair / "client/mist.json")
        old_path = pair / "exit/mist.json"
        old_path.write_text(json.dumps(dict(version=1, role="exit", listen_port=17870, origin_port=18000,
                                            access_key=client.access_key.hex())))
        backup = old_path.read_bytes()
        managed = upgrade_exit(old_path, self.base / "upgraded")
        config = load_exit(managed / "mist.json")
        self.assertEqual(load_keys(config.registry), {hashlib.sha256(client.access_key).digest()})
        self.assertEqual(old_path.read_bytes(), backup)
        self.assertEqual((managed / "carrier.key").read_bytes(), (old_path.parent / "carrier.key").read_bytes())

    def test_unsupported_or_ambiguous_configuration_is_rejected(self):
        path = self.base / "mist.json"
        data = dict(version=1, role="exit", origin_port=8000, listen_port=8001, access_key="11" * 32)
        for override in ({"version": True}, {"version": 2}, {"role": "client"}, {"origin_port": 8001},
                         {"access_key": "invalid"}, {"listen_port": 0}, {"extra": 1}):
            with self.subTest(override=override):
                path.write_text(json.dumps(data | override))
                with self.assertRaises(ValueError):
                    load_exit(path)
        path.write_text(json.dumps(data)[:-1] + ', "listen_port": 8123}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            load_exit(path)
