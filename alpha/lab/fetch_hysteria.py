"""Fetch the Windows Hysteria 2 release matching Mistgate's upstream core."""

import hashlib
import os
from pathlib import Path
import platform
import shutil
import tempfile
import urllib.request


VERSION = "2.12.3"
RELEASE = f"https://github.com/HyNetworks/hysteria/releases/download/app/v{VERSION}"
# GitHub release asset `digest` fields from the official tagged release:
# https://api.github.com/repos/HyNetworks/hysteria/releases/tags/app/v2.12.3
DIGESTS = {
    "amd64": "31c0fb6a92beac7fc43bef6e8a31ce681eac29d78feef7a5884f2c797bfdba24",
    "arm64": "c827581a16e8d1e8d9056e0dbe55ce08c1d9ebd0c967eb63e9ef5f83db853eef",
    "386": "bdc8f5c6a46f20603b4a7e6cf3c6f3f92dbfbffd72c7e7142e111e232b279a94",
}


def _sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def windows_asset():
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64", "x86": "386", "i386": "386"}.get(machine, machine)
    if arch not in DIGESTS:
        raise RuntimeError(f"No pinned release for {machine}")
    dest = Path(__file__).resolve().parents[1] / ".tools" / f"hysteria-windows-{arch}.exe"
    return dest, DIGESTS[arch]


def fetch():
    if os.name != "nt":
        raise RuntimeError("The pinned release assets in this helper are for Windows.")
    dest, digest = windows_asset()
    dest.parent.mkdir(exist_ok=True)
    if dest.is_file() and _sha256(dest) == digest:
        return dest
    temp = tempfile.NamedTemporaryFile(dir=dest.parent, prefix=dest.name, suffix=".part", delete=False)
    temp_path = Path(temp.name)
    try:
        with temp, urllib.request.urlopen(f"{RELEASE}/{dest.name}", timeout=90) as response:
            shutil.copyfileobj(response, temp)
        if _sha256(temp_path) != digest:
            raise ValueError(f"SHA-256 differs from the official {dest.name} release digest")
        temp_path.replace(dest)
    finally:
        temp_path.unlink(missing_ok=True)
    return dest


if __name__ == "__main__":
    print(fetch())
