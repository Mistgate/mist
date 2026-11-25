"""Create paired profiles for a Mist alpha client and a single-service exit."""

import argparse
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile

from lab.certs import make_cert
from mist_config import VERSION, port_number


def write_config(path, data):
    with path.open("x", encoding="utf-8") as output:
        path.chmod(0o600)
        json.dump(data, output, indent=2)
        output.write("\n")


def create_profiles(args):
    address = IPv4Address(args.server)
    if address.is_unspecified or address.is_multicast:
        raise ValueError("--server requires a unicast destination IPv4")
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
        make_cert(peer, days=30)
        shutil.copyfile(peer / "server.crt", client / "server.crt")
        cert, key = make_cert(tmp, days=30)
        shutil.copyfile(cert, client / "carrier.crt")
        cert.rename(peer / "carrier.crt")
        key.rename(peer / "carrier.key")
        common = {"version": VERSION, "access_key": secrets.token_hex(32)}
        write_config(client / "mist.json", dict(common, role="client", listen_port=args.listen_port,
                                                entry_a=args.entry_a, entry_b=args.entry_b))
        write_config(peer / "mist.json", dict(common, role="exit", listen_port=args.exit_port,
                                              origin_port=args.origin_port))
        bind_host = str(address) if address.is_loopback else "0.0.0.0"
        for label, udp, tcp in (("a", args.udp_a, args.entry_a), ("b", args.udp_b, args.entry_b)):
            password = secrets.token_urlsafe(32)
            filename = f"hysteria-{label}.json"
            write_config(peer / filename, {
                "listen": f"{bind_host}:{udp}", "auth": {"type": "password", "password": password},
                "tls": {"cert": "carrier.crt", "key": "carrier.key"},
                "acl": {"inline": [f"direct(127.0.0.1, tcp/{args.exit_port})", "reject(all)"]},
            })
            write_config(client / filename, {
                "server": f"{address}:{udp}", "auth": password,
                "tls": {"sni": "localhost", "ca": "carrier.crt"},
                "tcpForwarding": [{"listen": f"127.0.0.1:{tcp}", "remote": f"127.0.0.1:{args.exit_port}"}],
            })
        stage.rename(dest)
    return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new, private profile directory")
    parser.add_argument("--server", default="127.0.0.1", help="IPv4 of the Hysteria entries")
    parser.add_argument("--origin-port", type=int, required=True, help="port of the allowed loopback service on exit")
    parser.add_argument("--exit-port", type=int, default=17870)
    parser.add_argument("--listen-port", type=int, default=18080)
    parser.add_argument("--entry-a", type=int, default=17871)
    parser.add_argument("--entry-b", type=int, default=17872)
    parser.add_argument("--udp-a", type=int, default=4433)
    parser.add_argument("--udp-b", type=int, default=4434)
    args = parser.parse_args()
    try:
        dest = create_profiles(args)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f"profile setup failed: {exc}\n")
    print(f"Created client and exit profiles in {dest}")


if __name__ == "__main__":
    main()
