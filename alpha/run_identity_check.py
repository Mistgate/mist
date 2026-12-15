"""Verify a packaged exit identity rotation with real loopback Hysteria and curl."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from run_access_check import curl_result, serve_origin
from run_alpha_check import (HOST, allocate_ports, file_sha256, require, start_curl,
                             start_service, terminate, wait_for, watch_child)
from run_alpha_failure_check import refused_boot


ROOT = Path(__file__).resolve().parent
CERTIFICATES = ("carrier.crt", "server.crt")
CONFIGS = ("mist.json", "hysteria-a.json", "hysteria-b.json")


def verify_update(update, digest, original):
    require(file_sha256(update) == digest, "Prepared archive digest differs from the operator's digest")
    with ZipFile(update) as archive:
        require(sorted(archive.namelist()) == list(CERTIFICATES) and not archive.comment,
                "Expected exactly the two public certificates in the update")
        certs, fingerprints = {}, {}
        for name in CERTIFICATES:
            member = archive.getinfo(name)
            require(not member.comment and not member.extra, "Unexpected metadata in public update")
            data = archive.read(name)
            der = ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
            require(ssl.DER_cert_to_PEM_cert(der).encode() == data.replace(b"\r\n", b"\n"),
                    "Expected exactly one PEM certificate per member")
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=data.decode("ascii"))
            old_der = ssl.PEM_cert_to_DER_cert((original / name).read_text(encoding="ascii"))
            require(der != old_der, f"{name} did not rotate")
            certs[name] = data
            fingerprints[name] = {"before": hashlib.sha256(old_der).hexdigest(), "after": hashlib.sha256(der).hexdigest()}
        require(certs[CERTIFICATES[0]] != certs[CERTIFICATES[1]], "The two layers require independent identities")
        return certs, fingerprints


def verify_refresh(original, refreshed, certs):
    require({item.name for item in refreshed.iterdir()} == set(CERTIFICATES + CONFIGS),
            "Unexpected refreshed client profile members")
    for name in CERTIFICATES:
        require((refreshed / name).read_bytes() == certs[name], f"Refreshed {name} differs from public update")
    for name in CONFIGS:
        before = json.loads((original / name).read_text(encoding="utf-8-sig"))
        after = json.loads((refreshed / name).read_text(encoding="utf-8-sig"))
        require(before == after, f"Refresh changed credentials, endpoints or settings in {name}")


@contextmanager
def managed(tmp, name, role, script, config, hysteria):
    # Keep handles to our exact children. A headless Windows shell may be unable
    # to deliver CTRL_BREAK_EVENT to Mist during cleanup.
    log = tmp / (name + ".log")
    with ExitStack() as children, ExitStack() as services:
        proc = start_service(services, tmp, name, [sys.executable, "-u", script, "--config", config,
                             "--hysteria", hysteria], tmp, "READY " + role, mist=True)
        mode = "server" if role == "exit" else "client"
        pids = re.findall(rf"^READY carrier {mode} ([AB]) pid=(\d+)$", log.read_text(errors="replace"), re.M)
        require(sorted(label for label, _ in pids) == ["A", "B"], "Expected two managed Hysteria processes")
        guards = [children.enter_context(watch_child(int(pid))) for _, pid in pids]
        yield log
        require(proc.poll() is None and all(alive() for alive, _ in guards),
                f"A supporting service exited unexpectedly during {name}")


@contextmanager
def stale_client(tmp, name, script, directory, hysteria):
    # An original client may fail in the carrier's TLS handshake before the
    # local forward is ready. Keep the Mist application listener available so
    # curl still has to connect to it, and capture the actual Hysteria diagnosis.
    with ExitStack() as services:
        start_service(services, tmp, name, [sys.executable, "-u", script, "--config", directory / "mist.json"],
                      tmp, "READY client", mist=True)
        logs = []
        for label in ("a", "b"):
            log = tmp / f"{name}-{label}.log"
            with log.open("wb") as dest:
                proc = subprocess.Popen([hysteria, "client", "-c", f"hysteria-{label}.json"], cwd=directory,
                                        stdin=subprocess.DEVNULL, stdout=dest, stderr=subprocess.STDOUT,
                                        env=dict(os.environ, HYSTERIA_DISABLE_UPDATE_CHECK="1", HYSTERIA_LOG_LEVEL="info"))
            services.callback(terminate, proc)
            logs.append(log)
        wait_for(lambda: all(any(s in log.read_text(errors="replace") for s in
                                 ("x509:", "TCP forwarding listening")) for log in logs),
                 "Stale carriers did not attempt TLS or open their forwarding listeners")
        yield tmp / (name + ".log")
        wait_for(lambda: "certificate signed by unknown authority" in logs[0].read_text(errors="replace"),
                 "Hysteria A did not diagnose the stale trust anchor", seconds=5)


def failed_grant(log):
    match = wait_for(lambda: re.search(r"^session=1 event=terminal result=failed phase=grant reason=(\w+)"
                                       r"(?: verify_code=(\d+))?", log.read_text(errors="replace"), re.M),
                     "Expected a failed grant before an origin session", seconds=5)
    result = {"phase": "grant", "reason": match[1]}
    if match[2]:
        result["verify_code"] = int(match[2])
    return result


def check(hysteria, bundle_dir):
    scripts = {role: bundle_dir / f"mist-{role}.pyz" for role in ("init", "identity", "access", "exit", "client")}
    require(all(script.is_file() for script in scripts.values()), "Missing packaged Mist entry point")
    require(hysteria.is_file(), "Hysteria executable missing, supply --hysteria FILE")
    curl = shutil.which("curl.exe" if os.name == "nt" else "curl")
    require(curl is not None, "curl executable missing")
    cases = {}
    with tempfile.TemporaryDirectory(prefix="mist-identity-") as scratch, serve_origin() as origin:
        tmp = Path(scratch)
        listen, exit_port, entry_a, entry_b, udp_a, udp_b = allocate_ports(origin.server_port)
        profiles = tmp / "profiles"
        exit_config = profiles / "exit" / "mist.json"
        owner, friend = profiles / "client", tmp / "friend"
        update = tmp / "update.zip"
        allowed = []

        def cli(role, *args, success=True):
            proc = subprocess.run([sys.executable, scripts[role], *map(str, args)], cwd=tmp, capture_output=True,
                                  text=True, timeout=35)
            if success:
                require(proc.returncode == 0, f"mist-{role} command failed: {proc.stderr.strip()}")
            else:
                require(proc.returncode != 0, f"mist-{role} unexpectedly accepted invalid input")
            return proc

        def issue(name):
            cli("access", "issue", "--config", exit_config, "--name", name, "--output", tmp / name,
                "--server", HOST, "--listen-port", listen, "--entry-a", entry_a, "--entry-b", entry_b)

        def exercise(directory, name, denial=None):
            route = "/" + name
            config = directory / "mist.json"
            client = (stale_client(tmp, name, scripts["client"], directory, hysteria) if denial == "carrier_tls"
                      else managed(tmp, name, "client", scripts["client"], config, hysteria))
            with client as log, ExitStack() as jobs:
                result = curl_result(start_curl(jobs, curl, tmp, listen, route), route, denied=bool(denial))
                if denial:
                    terminal = failed_grant(log)
                    if denial == "mist_tls":
                        require(terminal["reason"] == "SSLCertVerificationError" and terminal.get("verify_code"),
                                "Stale inner trust did not fail certificate verification")
                    elif denial == "revocation":
                        require(terminal["reason"] in ("ConnectionError", "ConnectionResetError", "SSLEOFError"),
                                "Expected grant connection to close for the revoked profile")
                    result.update(denial=denial, client_terminal=terminal)
                else:
                    allowed.append(route)
            if denial == "carrier_tls":
                result["hysteria_tls_error"] = "certificate signed by unknown authority"
            with origin.lock:
                accepts, gets = len(origin.connections), list(origin.requests)
            require([r["path"] for r in gets] == allowed and len({r["connection"] for r in gets}) == accepts == len(allowed),
                    f"Unexpected origin connection or GET during {name}")
            result["origin_accepts_so_far"] = accepts
            cases[name] = result

        cli("init", "--output", profiles, "--server", HOST, "--origin-port", origin.server_port, "--exit-port", exit_port,
            "--legacy-shared-carriers", "--listen-port", listen, "--entry-a", entry_a, "--entry-b", entry_b, "--udp-a", udp_a, "--udp-b", udp_b)
        issue("friend")
        snapshots = {directory: {p.name: file_sha256(p) for p in directory.iterdir()} for directory in (owner, friend)}
        with managed(tmp, "exit-original", "exit", scripts["exit"], exit_config, hysteria):
            exercise(owner, "owner-before")
            exercise(friend, "friend-before")
            cli("access", "revoke", "--config", exit_config, "--name", "friend")
            prepared = json.loads(cli("identity", "prepare", "--config", exit_config, "--output", update).stdout)
            digest, generation = prepared["sha256"], prepared["generation"]
            certs, fingerprints = verify_update(update, digest, owner)
            wrong_digest = ("1" if digest.startswith("0") else "0") + digest[1:]
            rejected = tmp / "wrong-digest"
            failure = cli("identity", "refresh", "--config", owner / "mist.json", "--update", update, "--sha256",
                          wrong_digest, "--output", rejected, success=False)
            require("SHA-256 mismatch" in failure.stderr, "Expected a digest verification failure")
            require(not rejected.exists(), "Rejected refresh left a client profile behind")
            for directory in (owner, friend):
                target = tmp / (directory.name + "-updated")
                cli("identity", "refresh", "--config", directory / "mist.json", "--update", update,
                    "--sha256", digest, "--output", target)
                verify_refresh(directory, target, certs)
                require({p.name: file_sha256(p) for p in directory.iterdir()} == snapshots[directory],
                        "Client refresh modified an original profile")
            exercise(owner, "owner-after-prepare")
            exercise(friend, "friend-revoked-before", "revocation")
            blocked = cli("identity", "activate", "--config", exit_config, "--generation", generation, success=False)
            require("exit identity in use" in blocked.stderr, "Live activation must fail while the old exit is running")
        active = json.loads(cli("identity", "activate", "--config", exit_config, "--generation", generation).stdout)
        require(active["generation"] == generation, "Activation selected a different generation")

        owner_updated = tmp / (owner.name + "-updated")
        friend_updated = tmp / (friend.name + "-updated")
        with managed(tmp, "exit-rotated", "exit", scripts["exit"], exit_config, hysteria):
            issue("newcomer")
            exercise(owner_updated, "owner-updated")
            stale_boot = refused_boot(tmp, "owner-stale-managed",
                                      [sys.executable, "-u", scripts["client"], "--config", owner / "mist.json",
                                       "--hysteria", hysteria], "Hysteria client A exited during startup")
            exercise(owner, "owner-stale", "carrier_tls")
            cases["owner-stale"]["managed_startup"] = stale_boot
            # Isolate inner TLS from the carrier's trust check.
            inner_stale = tmp / "inner-stale"
            shutil.copytree(owner_updated, inner_stale)
            shutil.copyfile(owner / "server.crt", inner_stale / "server.crt")
            exercise(inner_stale, "owner-stale-mist-only", "mist_tls")
            exercise(friend_updated, "friend-revoked-updated", "revocation")
            newcomer = tmp / "newcomer"
            require(all((newcomer / name).read_bytes() == certs[name] for name in CERTIFICATES),
                    "Newly issued profile did not use the activated identity")
            exercise(newcomer, "newcomer-after")
            listing = cli("access", "list", "--config", exit_config).stdout.splitlines()
            require(sorted(listing[1:]) == ["friend\trevoked", "newcomer\tenabled", "owner\tenabled"],
                    "Unexpected managed registry status after rotation")
        with origin.lock:
            gets, accepts = list(origin.requests), len(origin.connections)
        require(len(allowed) == 5 and accepts == len(allowed) and [r["path"] for r in gets] == allowed,
                "Unexpected final origin traffic")
        return {
            "passed": True, "finished_utc": datetime.now(timezone.utc).isoformat(),
            "platform": platform.system(), "python": platform.python_version(), "topology": "loopback",
            "curl_version": subprocess.check_output([curl, "--disable", "--version"], text=True, timeout=5).splitlines()[0],
            "hysteria_sha256": file_sha256(hysteria), "entry_points": "pyz",
            "entry_point_sha256": {p.name: file_sha256(p) for p in scripts.values()},
            "update": {"generation": generation, "sha256": digest, "public_members": sorted(certs),
                       "certificate_der_sha256": fingerprints,
                       "wrong_digest_exit": failure.returncode, "wrong_digest_output_created": False,
                       "original_profiles_unchanged": True, "client_credentials_and_settings_preserved": True},
            "exit_and_carriers_restarted": True, "registry": {"friend": "revoked", "newcomer": "enabled", "owner": "enabled"},
            "cases": cases, "origin_accepts": accepts, "origin_gets": gets,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    binary = "hysteria-windows-amd64.exe" if os.name == "nt" else "hysteria-linux-amd64"
    parser.add_argument("--hysteria", type=Path, default=ROOT / ".tools" / binary)
    parser.add_argument("--bundle-dir", type=Path, default=ROOT, help="Directory with packaged Mist applications")
    parser.add_argument("--output", type=Path, help="Write verified JSON here (default: stdout)")
    args = parser.parse_args()
    report = check(args.hysteria.resolve(), args.bundle_dir.resolve())
    material = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(exist_ok=True, parents=True)
        args.output.write_text(material, encoding="utf-8")
        print(f"Passed. Report saved to {args.output}")
    else:
        print(material, end="")
