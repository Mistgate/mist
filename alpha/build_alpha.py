"""Build the portable Python applications and a shareable Mist alpha kit."""

import argparse
from pathlib import Path
import secrets
import tempfile
from zipfile import ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent
MODULES = {
    "init": ("lab/certs.py", "mist_registry.py"),
    "access": ("lab/certs.py", "mist_registry.py", "mist_identity.py", "mist_init.py"),
    "identity": ("lab/certs.py", "mist_registry.py", "mist_init.py"),
    "exit": ("mist_carrier_auth.py", "mist_carriers.py", "mist_registry.py", "mist_identity.py", "lab/session_wire.py", "lab/session_exit.py", "lab/shared_exit.py"),
    "client": ("mist_carriers.py", "lab/session_wire.py", "lab/session_client.py"),
}


def member(archive, name, data):
    # Stable across checkout timestamps, platform line endings and zlib backends.
    if name.endswith((".py", ".md")):
        data = data.replace(b"\r\n", b"\n")
    item = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    item.create_system = 3
    item.external_attr = 0o100644 << 16
    archive.writestr(item, data)


def publish(source, output):
    # Moving directly out of TemporaryDirectory retains its owner-only Windows ACL.
    # Public artifacts should inherit the destination directory's permissions.
    tmp = output / f".{source.name}.{secrets.token_hex(12)}.tmp"
    with tmp.open("xb") as target:
        try:
            target.write(source.read_bytes())
        except BaseException:
            target.close()
            tmp.unlink()
            raise
    try:
        return tmp.replace(output / source.name)
    finally:
        tmp.unlink(missing_ok=True)


def build(output):
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        stage = Path(tmp)
        for role, modules in MODULES.items():
            with ZipFile(stage / f"mist-{role}.pyz", "x") as archive:
                member(archive, "__main__.py", (ROOT / f"mist_{role}.py").read_bytes())
                member(archive, "mist_config.py", (ROOT / "mist_config.py").read_bytes())
                member(archive, "lab/__init__.py", b"")
                for name in modules:
                    member(archive, name, (ROOT / name).read_bytes())
        kit = stage / "mist-alpha.zip"
        with ZipFile(kit, "x") as archive:
            for role in MODULES:
                name = f"mist-{role}.pyz"
                member(archive, name, (stage / name).read_bytes())
            member(archive, "ALPHA.md", (ROOT / "ALPHA.md").read_bytes())
            member(archive, "run_alpha_check.py", (ROOT / "run_alpha_check.py").read_bytes())
            member(archive, "run_access_check.py", (ROOT / "run_access_check.py").read_bytes())
            member(archive, "run_alpha_failure_check.py", (ROOT / "run_alpha_failure_check.py").read_bytes())
            member(archive, "run_identity_check.py", (ROOT / "run_identity_check.py").read_bytes())
        for role in MODULES:
            name = f"mist-{role}.pyz"
            publish(stage / name, output)
        return publish(kit, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    print(build(parser.parse_args().output))
