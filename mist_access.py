"""Issue, list and revoke client profiles on a Mist exit host."""

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile

from mist_config import _unique_keys, load_exit, port_number
from mist_init import server_address, write_client_bundle
from mist_registry import issuing, list_profiles, revoke


def _carrier(directory, label, exit_port):
    filename = f"hysteria-{label}.json"
    cfg = json.loads((directory / filename).read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_keys)
    acl = {"inline": [f"direct(127.0.0.1, tcp/{exit_port})", "reject(all)"]}
    if not isinstance(cfg, dict) or cfg.get("acl") != acl:
        raise ValueError(f"{filename} must restrict carrier access to the Mist exit port")
    auth = cfg.get("auth")
    if not isinstance(auth, dict) or auth.get("type") != "password" or not isinstance(auth.get("password"), str) or not auth["password"]:
        raise ValueError(f"{filename} requires a carrier password")
    listen = cfg.get("listen")
    if not isinstance(listen, str) or ":" not in listen:
        raise ValueError(f"{filename} requires a UDP listen port")
    port = listen.rsplit(":", 1)[1]
    if not port.isascii() or not port.isdecimal():
        raise ValueError(f"invalid UDP port in {filename}")
    return port_number(int(port)), auth["password"]


def _sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _publish(stage, output):
    # mkdir claims this name without replacing even an empty directory on POSIX.
    # Publish mist.json last, after the certificates and both carriers are ready.
    output.mkdir(mode=0o700)
    published = []
    try:
        for filename in ("server.crt", "carrier.crt", "hysteria-a.json", "hysteria-b.json", "mist.json"):
            target = output / filename
            with (stage / filename).open("rb") as source, target.open("xb") as dest:
                published.append(target)
                target.chmod(0o600)
                shutil.copyfileobj(source, dest)
                dest.flush()
                os.fsync(dest.fileno())
        _sync_directory(output)
        _sync_directory(output.parent)
    except BaseException:
        for target in published:
            target.unlink(missing_ok=True)
        output.rmdir()
        raise


def issue(config, *, name, output, server, listen_port=18080, entry_a=17871, entry_b=17872):
    address = server_address(server)
    if address.is_loopback and {listen_port, entry_a, entry_b} & {config.listen_port, config.origin_port}:
        raise ValueError("overlapping client and exit TCP ports on loopback")
    carriers = [_carrier(config.directory, label, config.listen_port) for label in ("a", "b")]
    if carriers[0][0] == carriers[1][0]:
        raise ValueError("carrier UDP ports must be distinct")
    output = Path(output).absolute()
    if os.path.lexists(output):
        raise ValueError("profile output already exists; choose a new directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    raw_key = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".mist-issue-") as tmp:
        stage = Path(tmp)
        write_client_bundle(stage, address, listen_port, entry_a, entry_b, config.listen_port, carriers, raw_key)
        for cert in ("server.crt", "carrier.crt"):
            shutil.copyfile(config.directory / cert, stage / cert)
        with issuing(config.registry, name, raw_key):
            _publish(stage, output)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    issue_cmd = commands.add_parser("issue", help="create a named client profile")
    list_cmd = commands.add_parser("list", help="show profile names and status")
    revoke_cmd = commands.add_parser("revoke", help="disable a profile by name")
    for cmd in (issue_cmd, list_cmd, revoke_cmd):
        cmd.add_argument("--config", required=True, type=Path, help="local exit profile file")
    for cmd in (issue_cmd, revoke_cmd):
        cmd.add_argument("--name", required=True, help="unique profile name")
    issue_cmd.add_argument("--output", type=Path, required=True, help="new private client directory")
    issue_cmd.add_argument("--server", required=True, help="IPv4 address of the two Hysteria entries")
    issue_cmd.add_argument("--listen-port", type=int, default=18080)
    issue_cmd.add_argument("--entry-a", type=int, default=17871)
    issue_cmd.add_argument("--entry-b", type=int, default=17872)
    args = parser.parse_args(argv)
    try:
        config = load_exit(args.config)
        if config.registry is None:
            raise ValueError("legacy exit profile; first run mist-init --upgrade-exit with this config file")
        if args.command == "issue":
            output = issue(config, name=args.name, output=args.output, server=args.server,
                           listen_port=args.listen_port, entry_a=args.entry_a, entry_b=args.entry_b)
            print(f"Issued {args.name} in {output}")
        elif args.command == "list":
            print("NAME\tSTATUS")
            for name, enabled in list_profiles(config.registry):
                print(f"{name}\t{'enabled' if enabled else 'revoked'}")
        else:
            revoke(config.registry, args.name)
            print(f"Revoked {args.name}")
    except (OSError, ValueError) as exc:
        print(f"mist-access: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
