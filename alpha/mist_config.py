"""Versioned local profiles for the standalone single-service alpha."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import hashlib
import hmac
import os
from pathlib import Path
import re


VERSION = 1
REGISTRY_VERSION = 2
REGISTRY_FILE = "access.sqlite3"


def private_file(path):
    """Create exclusively with owner-only permissions before writing any bytes."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    return os.fdopen(fd, "wb")


@dataclass(frozen=True)
class ProfileSecret:
    seed: str = field(repr=False)

    def password(self, digest):
        return hmac.digest(bytes.fromhex(self.seed), b"mist/carrier/1\0" + digest, hashlib.sha256).hex()


@dataclass(frozen=True)
class Profile:
    directory: Path
    listen_port: int
    access_key: bytes = field(repr=False)


@dataclass(frozen=True)
class ClientProfile(Profile):
    entry_a: int
    entry_b: int


@dataclass(frozen=True)
class ExitProfile(Profile):
    origin_port: int
    registry: Path | None = None
    access_key: bytes | None = field(repr=False)


def port_number(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("port must be an integer from 1 through 65535")
    return value


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate field in Mist configuration")
        obj[key] = value
    return obj


def server_carriers(directory, exit_port, *, templates=None):
    """Read the two generated, single-service server configs before using them."""
    carriers = []
    for label in ("a", "b"):
        filename = f"hysteria-{label}.json"
        cfg = json.loads((directory / filename).read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_keys)
        acl = {"inline": [f"direct(127.0.0.1, tcp/{exit_port})", "reject(all)"]}
        if not isinstance(cfg, dict) or cfg.get("acl") != acl:
            raise ValueError(f"{filename} must restrict carrier access to the Mist exit port")
        # Managed profiles contain just these settings. Reject extra directives,
        # including differently cased aliases interpreted by the carrier parser.
        if set(cfg) != {"listen", "auth", "tls", "acl"}:
            raise ValueError(f"{filename} contains missing or unsupported server settings")
        if cfg["tls"] != {"cert": "carrier.crt", "key": "carrier.key"}:
            raise ValueError(f"{filename} must use the profile carrier certificate and key")
        auth = cfg["auth"]
        if (not isinstance(auth, dict) or set(auth) != {"type", "password"} or auth["type"] not in ("password", "mist-profile")
                or not isinstance(auth["password"], str) or not auth["password"]):
            raise ValueError(f"{filename} requires a carrier password")
        listen = cfg["listen"]
        if not isinstance(listen, str) or ":" not in listen:
            raise ValueError(f"{filename} requires a UDP listen port")
        port = listen.rsplit(":", 1)[1]
        if not port.isascii() or not port.isdecimal():
            raise ValueError(f"invalid UDP port in {filename}")
        secret = auth["password"]
        if auth["type"] == "mist-profile":
            if not re.fullmatch("[0-9a-f]{64}", secret):
                raise ValueError("invalid carrier seed")
            secret = ProfileSecret(secret)
        carriers.append((port_number(int(port)), secret))
        if templates is not None:
            templates[label.upper()] = cfg
    if isinstance(carriers[0][1], ProfileSecret) != isinstance(carriers[1][1], ProfileSecret):
        raise ValueError("mixed Hysteria authentication modes")
    if carriers[0][0] == carriers[1][0]:
        raise ValueError("carrier UDP ports must be distinct")
    return carriers


def _load(path, role, ports):
    path = Path(path).resolve()
    data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_keys)
    if not isinstance(data, dict) or type(data.get("version")) is not int:
        raise ValueError("unsupported Mist profile version")
    managed = role == "exit" and data["version"] == REGISTRY_VERSION
    if not managed and data["version"] != VERSION:
        raise ValueError("unsupported Mist profile version")
    if data.get("role") != role:
        raise ValueError(f"expected a {role} profile")
    if set(data) != {"version", "role", "registry" if managed else "access_key", *ports}:
        raise ValueError(f"missing or unknown fields in {role} profile")
    values = {key: port_number(data[key]) for key in ports}
    if len(set(values.values())) != len(ports):
        raise ValueError(f"{role} TCP ports must be distinct")
    if managed:
        if data["registry"] != REGISTRY_FILE:
            raise ValueError("invalid access registry filename")
        return dict(directory=path.parent, registry=path.parent / REGISTRY_FILE, access_key=None, **values)
    if not isinstance(data["access_key"], str) or not re.fullmatch("[0-9a-fA-F]{64}", data["access_key"]):
        raise ValueError("profile access_key must contain 64 hexadecimal characters")
    return dict(directory=path.parent, access_key=bytes.fromhex(data["access_key"]), **values)


def load_client(path):
    return ClientProfile(**_load(path, "client", ("listen_port", "entry_a", "entry_b")))


def load_exit(path):
    return ExitProfile(**_load(path, "exit", ("listen_port", "origin_port")))



@contextmanager
def identity_guard(config):
    """The running exit holds this lock. Activation requires an offline exit."""
    if config.registry is None:
        yield
        return
    fd = os.open(config.directory / ".identity.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError("exit identity in use; stop the exit before activation") from exc
        yield
    finally:
        os.close(fd)


def warn_expiry(directory, *, remaining=7 * 86400):
    import ssl
    import sys
    import time
    for name in ("server.crt", "carrier.crt"):
        path = directory / name
        if not path.is_file():
            continue
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(path))
        for cert in ctx.get_ca_certs():
            if ssl.cert_time_to_seconds(cert["notAfter"]) - time.time() <= remaining:
                print(f"mist-client: renew {name} before {cert['notAfter']}", file=sys.stderr, flush=True)
