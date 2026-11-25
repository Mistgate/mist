"""Issue, list and revoke client profiles on a Mist exit host."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile

from mist_config import load_exit, server_carriers
from mist_identity import active_directory
from mist_init import server_address, write_client_bundle
from mist_registry import ProfileExists, RegistryUnavailable, UnknownProfile, issuing, list_profiles, revoke


def _sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _publish(stage, output, rollback):
    # mkdir claims this name without replacing even an empty directory on POSIX.
    # Publish mist.json last, after the certificates and both carriers are ready.
    output.mkdir(mode=0o700)
    rollback.callback(output.rmdir)
    for filename in ("server.crt", "carrier.crt", "hysteria-a.json", "hysteria-b.json", "mist.json"):
        target = output / filename
        with (stage / filename).open("rb") as source, target.open("xb") as dest:
            rollback.callback(target.unlink, missing_ok=True)
            target.chmod(0o600)
            shutil.copyfileobj(source, dest)
            dest.flush()
            os.fsync(dest.fileno())
    _sync_directory(output)
    _sync_directory(output.parent)


class ExportExists(ValueError):
    pass


def issue(config, *, name, output, server, server_b=None, listen_port=18080, entry_a=17871, entry_b=17872):
    address = server_address(server)
    if address.is_loopback and {listen_port, entry_a, entry_b} & {config.listen_port, config.origin_port}:
        raise ValueError("overlapping client and exit TCP ports on loopback")
    output = Path(output).absolute()
    if os.path.lexists(output):
        raise ExportExists("profile output already exists; choose a new directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    raw_key = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".mist-issue-") as tmp, ExitStack() as rollback:
        stage = Path(tmp)
        with issuing(config.registry, name, raw_key):
            directory = active_directory(config)
            carriers = server_carriers(directory, config.listen_port)
            write_client_bundle(stage, address, listen_port, entry_a, entry_b, config.listen_port, carriers, raw_key,
                                server_b=server_b)
            for cert in ("server.crt", "carrier.crt"):
                shutil.copyfile(directory / cert, stage / cert)
            _publish(stage, output, rollback)
        # Keep ownership of all newly created files until the database commit succeeds.
        rollback.pop_all()
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    issue_cmd = commands.add_parser("issue", help="create a named client profile")
    list_cmd = commands.add_parser("list", help="show profile names and status")
    revoke_cmd = commands.add_parser("revoke", help="disable a profile by name")
    for cmd in (issue_cmd, list_cmd, revoke_cmd):
        cmd.add_argument("--config", required=True, type=Path, help="local exit profile file")
        cmd.add_argument("--json", action="store_true", help="write a versioned result for the local node agent")
    for cmd in (issue_cmd, revoke_cmd):
        cmd.add_argument("--name", required=True, help="unique profile name")
    issue_cmd.add_argument("--output", type=Path, required=True, help="new private client directory")
    issue_cmd.add_argument("--server", required=True, help="IPv4 of entry A (also B by default)")
    issue_cmd.add_argument("--server-b", help="client destination IPv4 for B, optionally a UDP relay to the same exit")
    issue_cmd.add_argument("--listen-port", type=int, default=18080)
    issue_cmd.add_argument("--entry-a", type=int, default=17871)
    issue_cmd.add_argument("--entry-b", type=int, default=17872)
    args = parser.parse_args(argv)
    try:
        config = load_exit(args.config)
        if config.registry is None:
            raise ValueError("legacy exit profile; first run mist-init --upgrade-exit with this config file")
        if args.command == "issue":
            output = issue(config, name=args.name, output=args.output, server=args.server, server_b=args.server_b,
                           listen_port=args.listen_port, entry_a=args.entry_a, entry_b=args.entry_b)
            result = {"name": args.name, "status": "enabled"}
            if not args.json:
                print(f"Issued {args.name} in {output}")
        elif args.command == "list":
            profiles = [{"name": name, "status": "enabled" if enabled else "revoked"}
                        for name, enabled in list_profiles(config.registry)]
            result = {"profiles": profiles}
            if not args.json:
                print("NAME\tSTATUS")
                for profile in profiles:
                    print(f"{profile['name']}\t{profile['status']}")
        else:
            revoke(config.registry, args.name)
            result = {"name": args.name, "status": "revoked"}
            if not args.json:
                print(f"Revoked {args.name}")
    except (OSError, ValueError) as exc:
        if args.json:
            if isinstance(exc, (ExportExists, FileExistsError)):
                code = "output_exists"
            elif isinstance(exc, ProfileExists):
                code = "profile_exists"
            elif isinstance(exc, UnknownProfile):
                code = "unknown_profile"
            elif isinstance(exc, (RegistryUnavailable, OSError)):
                code = "storage_error"
            else:
                code = "invalid_input"
            print(json.dumps({"version": 1, "operation": args.command, "ok": False, "error": code}))
        else:
            print(f"mist-access: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"version": 1, "operation": args.command, "ok": True, **result}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
