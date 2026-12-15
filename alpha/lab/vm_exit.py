"""Run one Hysteria benchmark exit in a Linux guest controlled over JSON lines."""

import argparse
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile

from .hy2 import server_at
from .download import DownloadExit, FileOrigin
from .probe import Origin
from .session_exit import SessionExit


def default_route():
    routes = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True)
    return routes.splitlines()[0].split() if routes.strip() else []


def guest_address(requested):
    command = ["ip", "-4", "-o", "address", "show"]
    if requested is None:
        route = default_route()
        if "dev" not in route:
            raise ValueError("guest has no default IPv4 interface; supply bind_host")
        command.extend(["dev", route[route.index("dev") + 1]])
    addresses = []
    for line in subprocess.check_output(command, text=True).splitlines():
        fields = line.split()
        address = ipaddress.IPv4Interface(fields[fields.index("inet") + 1]).ip
        if not address.is_loopback and not address.is_unspecified:
            addresses.append(str(address))
    if requested is None and addresses:
        return addresses[0]
    if requested in addresses:
        return requested
    raise ValueError("bind_host must be an IPv4 address assigned to a guest network interface")


def environment(binary):
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    version = subprocess.check_output([binary, "version"], text=True, stderr=subprocess.STDOUT)
    version_line = next(line for line in version.splitlines() if line.startswith("Version:"))
    return {
        "os": platform.freedesktop_os_release()["PRETTY_NAME"],
        "kernel": platform.release(), "python": platform.python_version(),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "transport_version": version_line.split(":", 1)[1].strip(), "transport_sha256": digest,
    }


def run(binary):
    request = json.loads(sys.stdin.readline())
    host = guest_address(request.get("bind_host"))
    target_host = "127.0.0.1"
    windows_peer = None
    target_options = {}
    if request.get("split_entries"):
        route = default_route()
        if "via" not in route:
            raise ValueError("split ingress requires a WSL NAT default IPv4 gateway")
        windows_peer = str(ipaddress.IPv4Address(route[route.index("via") + 1]))
        target_host = host
        target_options = {"bind_host": host, "allowed_peers": (host, windows_peer)}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((host, 0))
        port = udp.getsockname()[1]
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mist-vm-exit-")))
        (directory / "server.crt").write_text(request["certificate"], encoding="ascii")
        (directory / "server.key").write_text(request["private_key"], encoding="ascii")
        plain = request.get("plain", False)
        file_size = request.get("file_bytes")
        if file_size is None:
            origin = stack.enter_context(Origin(**target_options) if plain else Origin())
        else:
            if plain:
                raise ValueError("file benchmark requires the session layer")
            origin = stack.enter_context(FileOrigin(directory, file_size))
        session = None
        target_port = origin.port
        if not plain:
            session_class = SessionExit if file_size is None else DownloadExit
            if file_size is not None:
                target_options["drop_first_resume_reply"] = request.get("drop_first_resume_reply", False)
            session = stack.enter_context(session_class(origin.port, directory, bytes.fromhex(request["token"]),
                                                        **target_options))
            target_port = session.port
        stack.enter_context(server_at(
            binary, directory, host, port, target_port, request["password"], target_host=target_host
        ))
        ready = {
            "event": "ready", "udp_host": host, "udp_port": port,
            "target_host": target_host, "target_port": target_port,
            "environment": environment(binary),
        }
        if windows_peer is not None:
            ready.update(windows_peer=windows_peer, allowed_target_peers=[host, windows_peer])
        if file_size is not None:
            ready["file"] = {"size": origin.size, "sha256": origin.sha256}
        print(json.dumps(ready), flush=True)
        for line in sys.stdin:
            command = json.loads(line)
            if command == "stop":
                return
            if command != "snapshot":
                raise ValueError("unknown guest control command")
            print(json.dumps({
                "event": "snapshot", "exit": session.snapshot() if session else None,
                "origin_connections": origin.snapshot(),
            }), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    os.umask(0o077)  # Includes the TLS key and Hysteria's temporary password-bearing config.
    run(parser.parse_args().binary.resolve(strict=True))
