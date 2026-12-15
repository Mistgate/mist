"""Generate a temporary TLS identity for the loopback benchmark."""

import os
from pathlib import Path
import shutil
import subprocess


def _openssl():
    executable = shutil.which("openssl")
    if executable:
        return executable
    git = shutil.which("git")
    if os.name == "nt" and git:
        for parent in Path(git).resolve().parents:
            for subdir in ("mingw64/bin", "usr/bin"):
                candidate = parent / subdir / "openssl.exe"
                if candidate.is_file():
                    return str(candidate)
    raise RuntimeError("Install OpenSSL or Git for Windows to generate a loopback certificate.")


def make_cert(tempdir, *, days=2, profile_ca=False):
    """Return (cert, key) PEM paths in the caller's temporary directory."""
    directory = Path(tempdir).resolve()
    cert = directory / "server.crt"
    key = directory / "server.key"
    # These self-issued endpoints are explicitly trusted by the client bundle.
    # OpenSSL's system configuration may or may not mark them as CAs by default.
    ca_extensions = ("-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                     "-addext", "keyUsage=critical,digitalSignature,keyCertSign") if profile_ca else ()
    result = subprocess.run(
        [
            _openssl(), "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", str(days),
            "-sha256", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
            "-addext", "extendedKeyUsage=serverAuth",
            *ca_extensions,
            "-keyout", str(key), "-out", str(cert),
        ],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"OpenSSL could not generate the certificate: {result.stderr.strip()}")
    return cert, key
