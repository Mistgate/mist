"""Run one Mist field trial on a single host, controlled by JSON lines on stdin/stdout."""

import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from .download import FileOrigin, sha256_file
from .hy2 import HOST, server_at
from .probe import Origin
from .session_exit import SessionExit
from .vm_exit import environment as linux_environment


class PeerError(Exception):
    """A diagnostic safe to return through the control channel."""


def environment(binary):
    if sys.platform.startswith("linux"):
        return linux_environment(binary)
    version = subprocess.check_output([binary, "version"], text=True, stderr=subprocess.STDOUT)
    return {
        "os": platform.platform(), "kernel": platform.release(), "python": platform.python_version(),
        "boot_id": None, "transport_sha256": sha256_file(binary),
        "transport_version": next(line.split(":", 1)[1].strip() for line in version.splitlines()
                                  if line.startswith("Version:")),
    }


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


def configuration(request):
    if not isinstance(request, dict):
        raise PeerError("expected an initial JSON object")
    try:
        if not isinstance(request["bind_host"], str):
            raise ValueError
        host = str(ipaddress.IPv4Address(request["bind_host"]))
    except (KeyError, ValueError):
        raise PeerError("bind_host must be a local IPv4 address or 0.0.0.0") from None
    ports = (request.get("port_a"), request.get("port_b"))
    if any(type(port) is not int or not 1 <= port <= 65535 for port in ports) or ports[0] == ports[1]:
        raise PeerError("port_a and port_b must be distinct UDP ports in 1..65535")
    for name in ("password", "certificate", "private_key", "token"):
        if not isinstance(request.get(name), str) or not request[name]:
            raise PeerError(f"missing or empty {name}")
    try:
        token = bytes.fromhex(request["token"])
    except ValueError:
        token = b""
    if len(token) != 32:
        raise PeerError("token must encode 32 bytes in hex")
    size = request.get("file_bytes")
    if size is not None and (type(size) is not int or not 1 <= size <= 64 * 1024 * 1024):
        raise PeerError("file_bytes must be 1 byte to 64 MiB")
    return host, ports, token, size


def run(binary):
    first = sys.stdin.readline()
    if not first:
        return
    request = json.loads(first)
    host, ports, token, size = configuration(request)
    try:
        metadata = environment(binary.resolve(strict=True))
    except (OSError, subprocess.SubprocessError, StopIteration, ValueError):
        raise PeerError("could not read Hysteria version, binary digest or host metadata") from None
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mist-field-peer-")))
        (directory / "server.crt").write_text(request["certificate"], encoding="ascii")
        (directory / "server.key").write_text(request["private_key"], encoding="ascii")
        origin = stack.enter_context(Origin() if size is None else FileOrigin(directory, size))
        try:
            session = stack.enter_context(SessionExit(origin.port, directory, token))
        except OSError:
            raise PeerError("could not start the loopback Mist exit; check certificate and private key") from None
        for label, port in zip(("A", "B"), ports):
            try:
                stack.enter_context(server_at(binary, directory, host, port, session.port, request["password"]))
            except (OSError, RuntimeError):
                # A transport startup error can contain its raw log. Report only public configuration.
                raise PeerError(f"Hysteria {label} could not start on {host}:{port}/udp; "
                                "check the local bind address, port availability and permissions") from None
        file_info = {} if size is None else {"file": {"size": origin.size, "sha256": origin.sha256}}
        emit("ready", udp_host=host, port_a=ports[0], port_b=ports[1], target_host=HOST,
             target_port=session.port, environment=metadata, **file_info)
        for line in sys.stdin:
            command = json.loads(line)
            if command == "stop":
                return
            if command != "snapshot":
                raise PeerError("unknown control command")
            emit("snapshot", exit=session.snapshot(), origin_connections=origin.snapshot())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        run(args.binary.resolve())
    except PeerError as exc:
        emit("error", error=str(exc))
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        emit("error", error=f"field peer failed ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
