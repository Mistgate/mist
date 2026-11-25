"""Versioned local profiles for the standalone single-service alpha."""

from dataclasses import dataclass, field
import json
from pathlib import Path
import re


VERSION = 1
REGISTRY_VERSION = 2
REGISTRY_FILE = "access.sqlite3"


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
