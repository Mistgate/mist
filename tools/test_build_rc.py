import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_rc


class ReleaseTests(unittest.TestCase):
    def test_version(self):
        current = (build_rc.ROOT / "version.go").read_bytes().replace(b"\r\n", b"\n")
        version = build_rc.release_version(current, None)
        self.assertEqual(build_rc.release_version(current, version), version)
        with self.assertRaises(ValueError):
            build_rc.release_version(current, version + "0")
        with self.assertRaises(ValueError):
            build_rc.release_version(b'const Version = "v1.0.0"', None)

    def test_archives(self):
        files = {"bin/a": (b"example", True), "LICENSE": (b"license", False)}
        with tempfile.TemporaryDirectory() as work:
            a, b = Path(work) / "a.zip", Path(work) / "b.zip"
            build_rc.write_zip(a, files)
            build_rc.write_zip(b, dict(reversed(list(files.items()))))
            self.assertEqual(build_rc.sha256(a), build_rc.sha256(b))
            with zipfile.ZipFile(a) as z:
                self.assertEqual(z.namelist(), sorted(files))
                self.assertEqual(z.read("bin/a"), b"example")
                self.assertEqual(z.getinfo("bin/a").external_attr >> 16 & 0o777, 0o755)
                self.assertEqual(z.getinfo("LICENSE").external_attr >> 16 & 0o777, 0o644)
            with self.assertRaises(FileExistsError):
                build_rc.write_zip(a, files)

    def test_windows_checkout_uses_committed_bytes(self):
        if not (build_rc.ROOT / ".git").exists():
            self.skipTest("requires a Git checkout")
        git = build_rc.git
        with patch.object(build_rc, "git", side_effect=lambda *args: git(
                "-c", "core.autocrlf=true", "-c", "core.eol=crlf", *args)):
            files = build_rc.source_tree("HEAD")
        for name in ("go.mod", "mist.go", "README.md"):
            self.assertEqual(files[name][0], git("show", "HEAD:" + name))
        if "version.go" in files:
            build_rc.release_version(files["version.go"][0], None)

    def test_unsafe_git_entry(self):
        for name in ("../escape", "/absolute", "C:/file", "dir\\..\\file", "link"):
            with self.subTest(name=name):
                data = io.BytesIO()
                entry = zipfile.ZipInfo(name)
                if name == "link":
                    entry.external_attr = 0o120777 << 16
                with zipfile.ZipFile(data, "w") as archive:
                    archive.writestr(entry, b"example")
                with patch.object(build_rc, "git", return_value=data.getvalue()):
                    with self.assertRaises(ValueError):
                        build_rc.source_tree("HEAD")

    def test_tool_targets(self):
        for target, tools in build_rc.TARGETS.items():
            with self.subTest(target=target):
                self.assertEqual("mist-memory" in tools, target == "windows-amd64")
                for name in tools:
                    self.assertTrue((build_rc.ROOT / "cmd" / name).is_dir())
