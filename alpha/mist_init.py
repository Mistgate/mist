"""Create paired profiles for a Mist alpha client and a single-service exit."""

import argparse
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile

from lab.certs import make_cert
from mist_config import REGISTRY_FILE, REGISTRY_VERSION, VERSION, load_exit, port_number, server_carriers
from mist_registry import initialize
from mist_config import ProfileSecret, private_file


def write_config(path, data):
    with private_file(path) as output:
        output.write((json.dumps(data, indent=2) + "\n").encode())


def server_address(server, option="--server"):
    address = IPv4Address(server)
    if address.is_unspecified or address.is_multicast or int(address) == 0xffffffff:
        raise ValueError(f"{option} requires a unicast destination IPv4")
    return address


def write_client_bundle(directory, server, listen_port, entry_a, entry_b, exit_port, carriers, access_key, *, server_b=None):
    address = server_address(server)
    secondary = address if server_b is None else server_address(server_b, "--server-b")
    if len({port_number(p) for p in (listen_port, entry_a, entry_b)}) != 3:
        raise ValueError("client TCP ports must be distinct")
    write_config(directory / "mist.json", dict(version=VERSION, access_key=access_key.hex(),
                 role="client", listen_port=listen_port, entry_a=entry_a, entry_b=entry_b))
    for label, tcp, destination, (udp, password) in zip(("a", "b"), (entry_a, entry_b),
                                                        (address, secondary), carriers, strict=True):
        if isinstance(password, ProfileSecret):
            password = password.password(hashlib.sha256(access_key).digest())
        write_config(directory / f"hysteria-{label}.json", {
            "server": f"{destination}:{udp}", "auth": password,
            "tls": {"sni": "localhost", "ca": "carrier.crt"},
            "tcpForwarding": [{"listen": f"127.0.0.1:{tcp}", "remote": f"127.0.0.1:{exit_port}"}],
        })


def initialize_exit(directory, listen_port, origin_port, owner_key):
    initialize(directory / REGISTRY_FILE, "owner", owner_key)
    write_config(directory / "mist.json", dict(version=REGISTRY_VERSION, role="exit",
                 listen_port=listen_port, origin_port=origin_port, registry=REGISTRY_FILE))


def publish_directory(stage, destination):
    if os.name == "posix":
        # POSIX rename can overwrite someone else's empty directory. Reserve our own first.
        destination.mkdir(mode=0o700)
        try:
            stage.replace(destination)
        except BaseException:
            destination.rmdir()
            raise
    else:
        stage.rename(destination)


def upgrade_exit(config_path, output):
    old = load_exit(config_path)
    if old.registry is not None:
        raise ValueError("exit already has an access registry")
    if os.path.lexists(output):
        raise ValueError("upgrade output already exists; choose a new directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".mist-upgrade-", dir=output.parent) as tmp:
        stage = Path(tmp) / "exit"
        stage.mkdir(mode=0o700)
        for name in ("server.crt", "server.key", "carrier.crt", "carrier.key", "hysteria-a.json", "hysteria-b.json"):
            with private_file(stage / name) as out:
                out.write((old.directory / name).read_bytes())
        server_carriers(stage, old.listen_port)
        initialize_exit(stage, old.listen_port, old.origin_port, old.access_key)
        publish_directory(stage, output)
    return output


def create_profiles(args):
    address = server_address(args.server)
    secondary = getattr(args, "server_b", None)
    if secondary is not None:
        secondary = server_address(secondary, "--server-b")
    groups = [[args.listen_port, args.entry_a, args.entry_b], [args.exit_port, args.origin_port],
              [args.udp_a, args.udp_b]]
    if address.is_loopback:
        groups.append(groups[0] + groups[1])
    for group in groups:
        if len({port_number(port) for port in group}) != len(group):
            raise ValueError("overlapping ports on the same host and transport")
    dest = args.output.absolute()
    if os.path.lexists(dest):
        raise ValueError("profile output already exists; choose a new directory")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".mist-init-", dir=dest.parent) as tmp:
        stage = Path(tmp) / "profiles"
        stage.mkdir(mode=0o700)
        client, peer = stage / "client", stage / "exit"
        client.mkdir(mode=0o700)
        peer.mkdir(mode=0o700)
        # Each layer has its own private key and each entry has its own password.
        make_cert(peer, days=30, profile_ca=True)
        shutil.copyfile(peer / "server.crt", client / "server.crt")
        cert, key = make_cert(tmp, days=30, profile_ca=True)
        shutil.copyfile(cert, client / "carrier.crt")
        cert.rename(peer / "carrier.crt")
        key.rename(peer / "carrier.key")
        owner_key = secrets.token_bytes(32)
        initialize_exit(peer, args.exit_port, args.origin_port, owner_key)
        # A describes this exit. B may be an external relay forwarding to the
        # same exit, so its advertised address never expands the exit's bind.
        bind_host = str(address) if address.is_loopback else "0.0.0.0"
        carriers = []
        for label, udp in (("a", args.udp_a), ("b", args.udp_b)):
            legacy = getattr(args, "legacy_shared_carriers", False)
            password = secrets.token_hex(32)
            carriers.append((udp, password if legacy else ProfileSecret(password)))
            filename = f"hysteria-{label}.json"
            write_config(peer / filename, {
                "listen": f"{bind_host}:{udp}", "auth": {"type": "password" if legacy else "mist-profile", "password": password},
                "tls": {"cert": "carrier.crt", "key": "carrier.key"},
                "acl": {"inline": [f"direct(127.0.0.1, tcp/{args.exit_port})", "reject(all)"]},
            })
        write_client_bundle(client, address, args.listen_port, args.entry_a, args.entry_b,
                            args.exit_port, carriers, owner_key, server_b=secondary)
        publish_directory(stage, dest)
    return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new, private profile directory")
    parser.add_argument("--server", default="127.0.0.1", help="IPv4 of entry A (also B by default)")
    parser.add_argument("--server-b", help="client destination IPv4 for B, optionally a UDP relay to the same exit")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--origin-port", type=int, help="port of the allowed loopback service on exit")
    action.add_argument("--upgrade-exit", type=Path, metavar="V1_CONFIG", help="convert a v1 exit into a new directory")
    parser.add_argument("--exit-port", type=int, default=17870)
    parser.add_argument("--listen-port", type=int, default=18080)
    parser.add_argument("--entry-a", type=int, default=17871)
    parser.add_argument("--entry-b", type=int, default=17872)
    parser.add_argument("--udp-a", type=int, default=4433)
    parser.add_argument("--udp-b", type=int, default=4434)
    parser.add_argument("--legacy-shared-carriers", action="store_true",
                        help="external-carrier compatibility only: shared passwords survive profile revocation")
    args = parser.parse_args()
    try:
        if args.upgrade_exit:
            print(f"Created managed exit profile in {upgrade_exit(args.upgrade_exit, args.output.absolute())}")
            return
        dest = create_profiles(args)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f"profile setup failed: {exc}\n")
    print(f"Created client and exit profiles in {dest}")


if __name__ == "__main__":
    main()
