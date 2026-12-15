"""Verify that the packaged Mist client terminates requests on transport or TLS failure."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from run_access_check import STREAMS, curl_result, prefix_received, serve_origin
from run_alpha_check import (CUT, HOST, allocate_ports, attached, cleanup_service, file_sha256, require,
                             start_curl, start_service, stop_mist, terminate, wait_for, watch_child)


ROOT = Path(__file__).resolve().parent


def openssl_executable():
    found = shutil.which("openssl")
    if found:
        return found
    git = shutil.which("git")
    if os.name == "nt" and git:
        for parent in Path(git).resolve().parents:
            for subdir in ("mingw64/bin", "usr/bin"):
                candidate = parent / subdir / "openssl.exe"
                if candidate.is_file():
                    return str(candidate)
    raise RuntimeError("Install OpenSSL or Git for Windows")


def expire_certificate(profiles):
    # Issue a fresh test certificate with a valid interval wholly in the past.
    # The carrier certificate and its private key stay valid.
    peer = profiles / "exit"
    binary = openssl_executable()
    (peer / "index.txt").touch()
    (peer / "serial").write_text("01\n", encoding="ascii")
    (peer / "ca.cnf").write_text(
        "[ca]\ndefault_ca=local\n[local]\ndatabase=index.txt\nnew_certs_dir=.\nserial=serial\n"
        "default_md=sha256\npolicy=names\nx509_extensions=server\n[names]\ncommonName=supplied\n"
        "[server]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyCertSign\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n", encoding="ascii")

    def openssl(*args):
        subprocess.run([binary, *args], cwd=peer, check=True, capture_output=True, timeout=10)

    openssl("req", "-new", "-key", "server.key", "-subj", "/CN=localhost", "-out", "cert.req")
    openssl("ca", "-selfsign", "-batch", "-notext", "-config", "ca.cnf", "-cert", "server.crt",
            "-keyfile", "server.key", "-startdate", "20010101000000Z", "-enddate", "20020101000000Z",
            "-in", "cert.req", "-out", "expired.crt")
    (peer / "expired.crt").replace(peer / "server.crt")
    shutil.copyfile(peer / "server.crt", profiles / "client" / "server.crt")


def incompatible_versions(scripts, profiles):
    outcomes = {}
    for role in ("client", "exit"):
        directory = profiles / role
        config = json.loads((directory / "mist.json").read_text(encoding="utf-8"))
        config["version"] = 999
        incompatible = directory / "incompatible.json"
        incompatible.write_text(json.dumps(config), encoding="utf-8")
        proc = subprocess.run([sys.executable, scripts[role], "--config", incompatible], cwd=directory,
                              capture_output=True, timeout=5)
        require(proc.returncode != 0 and not proc.stdout and
                proc.stderr.strip() == f"mist-{role}: unsupported Mist profile version".encode(),
                f"The {role} must exit with an unsupported profile version diagnostic before readiness")
        outcomes[role] = {"exit_code": proc.returncode, "phase": "startup", "reason": "unsupported Mist profile version"}
    return outcomes


def verify_expired_handshake(entry, profiles):
    tls = ssl.create_default_context(cafile=str(profiles / "client" / "server.crt"))
    tls.set_alpn_protocols(["mist-alpha-grant/1"])
    with socket.create_connection((HOST, entry), timeout=3) as raw:
        try:
            with tls.wrap_socket(raw, server_hostname="localhost"):
                raise RuntimeError("Expired test certificate accepted")
        except ssl.SSLCertVerificationError as exc:
            require(exc.verify_code == 10, f"Expected X509_V_ERR_CERT_HAS_EXPIRED, got {exc.verify_code}")
            return {"verify_code": exc.verify_code, "reason": "certificate has expired", "not_after_utc": "2002-01-01"}


def client_terminal(log, phase):
    pattern = rf"^session=1 event=terminal result=failed phase={phase} reason=([A-Za-z]+)\b(.*)$"
    match = wait_for(lambda: re.search(pattern, log.read_text(errors="replace"), re.MULTILINE),
                     f"Expected a failed client session in phase {phase}", seconds=5)
    result = {"phase": phase, "reason": match.group(1)}
    if phase == "grant":
        fields = match.group(2).split()
        require("verify_code=10" in fields and "certificate=expired" in fields,
                "The packaged client must identify an expired certificate")
        result.update(verify_code=10, certificate="expired")
    return result


def failed_curl(job, expected, status):
    proc, body, metrics = job
    code = proc.wait(10)
    allowed = (18, 56) if status == 200 else (52, 56)
    require(code in allowed, f"Expected curl to detect the incomplete stream, got {code}")
    require(metrics.read_text(encoding="utf-8", errors="replace").split()[-2:] == [f"{status:03}", "1"],
            "Unexpected HTTP status or curl connection count")
    require(body.read_bytes() == expected, "Unexpected bytes at the application")
    return {"curl_exit": code, "http_status": status, "curl_connections": 1, "received_bytes": len(expected),
            "received_sha256": file_sha256(body)}


def refused_boot(tmp, name, args, diagnostic):
    log = tmp / (name + ".log")
    with ExitStack() as services:
        with log.open("wb") as dest:
            proc = subprocess.Popen(args, cwd=tmp, stdin=subprocess.DEVNULL, stdout=dest, stderr=subprocess.STDOUT,
                                    creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        services.callback(cleanup_service, proc, True)
        def stopped():
            require("READY client " not in log.read_text(errors="replace"), f"{name} accepted local clients")
            return proc.poll() is not None
        wait_for(stopped, f"{name} did not terminate", seconds=35)
        require(proc.returncode != 0 and diagnostic in log.read_text(errors="replace"),
                f"Expected a startup failure for {name}")
        return {"exit_code": proc.returncode, "ready": False}


def managed_startup(tmp, stack, scripts, profiles, hysteria, curl, listen, origin):
    config = profiles / "client" / "mist.json"
    client_cmd = [sys.executable, "-u", scripts["client"], "--config", config, "--hysteria", hysteria]
    peer = profiles / "exit"
    start_service(stack, tmp, "exit", [sys.executable, "-u", scripts["exit"], "--config", peer / "mist.json"],
                  tmp, "READY exit", mist=True)

    def server(label, name):
        return start_service(stack, tmp, name, [hysteria, "server", "-c", f"hysteria-{label}.json"],
                             peer, "server up and running")

    servers = {"a": server("a", "server-a"), "b": server("b", "server-b")}
    # A is healthy. B still must reject an untrusted server certificate.
    b_config = config.parent / "hysteria-b.json"
    original = b_config.read_bytes()
    modified = json.loads(original)
    modified["tls"]["ca"] = "server.crt"
    b_config.write_text(json.dumps(modified), encoding="utf-8")
    result = {"untrusted_carrier_b": refused_boot(tmp, "untrusted-b", client_cmd,
                                                 "Hysteria client B exited during startup")}
    b_config.write_bytes(original)
    origin.release.set()
    for missing, live in (("a", "b"), ("b", "a")):
        terminate(servers[missing])
        name = "client-only-" + live
        client = start_service(stack, tmp, name, client_cmd, tmp, "READY client ", mist=True)
        log = tmp / (name + ".log")
        startup = log.read_text(errors="replace")
        marker = f"DEGRADED client active={live.upper()} unavailable={missing.upper()} reason=carrier_connect_timeout"
        require(marker in startup, f"Expected a degraded startup with only {live.upper()}")
        pids = re.findall(r"^READY carrier client ([AB]) pid=(\d+)$", startup, re.M)
        require(len(pids) == 1 and pids[0][0] == live.upper(), "Unexpected active client carriers")
        with watch_child(int(pids[0][1])) as (alive, _):
            route = "/owner.bin" if live == "b" else "/fresh-a"
            result[name] = curl_result(start_curl(stack, curl, tmp, listen, route), route)
            require(attached(log, live.upper()) == ["1"] and not attached(log, missing.upper()),
                    f"Expected a single session attached to {live.upper()}")
            result[name].update(startup=marker, shutdown=stop_mist(client))
            wait_for(lambda: not alive(), "The managed Hysteria child survived client shutdown", seconds=3)
            result[name]["carrier_children_after_shutdown"] = 0
        if missing == "a":
            servers["a"] = server("a", "server-a-restarted")
    terminate(servers["a"])
    result["both_carriers_unavailable"] = refused_boot(tmp, "no-carriers", client_cmd,
                                                      "both Hysteria client paths are unavailable")
    with origin.lock:
        gets, accepts = list(origin.requests), len(origin.connections)
    require([item["path"] for item in gets] == ["/owner.bin", "/fresh-a"] and
            len({r["connection"] for r in gets}) == accepts == 2, "Unexpected origin traffic during managed startup")
    result.update(origin_accepts=accepts, origin_gets=gets)
    return result


def scenario(scripts, hysteria, curl, fault):
    with tempfile.TemporaryDirectory(prefix="mist-failure-") as scratch, serve_origin() as origin, ExitStack() as stack:
        tmp = Path(scratch)
        profiles = tmp / "profiles"
        listen, exit_port, a, b, udp_a, udp_b = allocate_ports(origin.server_port)
        subprocess.run([sys.executable, scripts["init"], "--output", profiles, "--server", HOST,
                        "--legacy-shared-carriers", "--origin-port", str(origin.server_port), "--listen-port", str(listen),
                        "--exit-port", str(exit_port), "--entry-a", str(a), "--entry-b", str(b),
                        "--udp-a", str(udp_a), "--udp-b", str(udp_b)], cwd=tmp, check=True,
                       stdout=subprocess.DEVNULL, timeout=30)
        if fault == "managed_client_startup":
            return managed_startup(tmp, stack, scripts, profiles, hysteria, curl, listen, origin)
        outcome = {}
        if fault == "both_client_carriers_lost":
            outcome["unsupported_profile_versions"] = incompatible_versions(scripts, profiles)
        if fault == "expired_exit_certificate":
            expire_certificate(profiles)

        def mist(role):
            return start_service(stack, tmp, role, [sys.executable, "-u", scripts[role], "--config",
                                 profiles / role / "mist.json"], tmp, "READY " + role, mist=True)

        exit_process = mist("exit")
        carriers = {}
        for role, mode in (("exit", "server"), ("client", "client")):
            marker = "server up and running" if mode == "server" else "TCP forwarding listening"
            for path in ("a", "b"):
                carriers[role, path] = start_service(stack, tmp, f"hy-{role}-{path}",
                                                     [hysteria, mode, "-c", f"hysteria-{path}.json"],
                                                     profiles / role, marker)
        client = mist("client")
        log = tmp / "client.log"
        if fault == "expired_exit_certificate":
            outcome["tls_handshake"] = verify_expired_handshake(a, profiles)
            outcome["curl"] = failed_curl(start_curl(stack, curl, tmp, listen, "/before"), b"", 0)
            outcome["client_terminal"] = client_terminal(log, "grant")
            require(outcome["client_terminal"]["reason"] == "SSLCertVerificationError",
                    "The packaged client did not report a certificate verification error")
            expected_gets = 0
        else:
            body = STREAMS["/owner.bin"]
            download = start_curl(stack, curl, tmp, listen, "/owner.bin")
            wait_for(lambda: prefix_received(download, body), "curl did not receive a verified prefix")
            require(attached(log, "A") == ["1"] and not attached(log, "B"), "Download must begin over path A")
            victims = ([carriers["client", "b"], carriers["client", "a"]]
                       if fault == "both_client_carriers_lost" else [exit_process])
            services = [client, exit_process, *carriers.values()]
            require(all(proc.poll() is None for proc in services), "A service exited before the fault")
            started = time.monotonic()
            for proc in victims:
                proc.kill()
            for proc in victims:
                proc.wait(3)
            outcome["curl"] = failed_curl(download, body[:CUT], 200)
            outcome["time_to_curl_exit_ms"] = round((time.monotonic() - started) * 1000, 1)
            outcome["client_terminal"] = client_terminal(log, "session")
            require(all(proc.poll() is None for proc in services if proc not in victims),
                    "An unrelated service also exited")
            outcome.update(verified_bytes_before_fault=CUT, advertised_bytes=len(body),
                           curl_ended_before_origin_released_tail=True)
            expected_gets = 1

        with origin.lock:
            accepts, gets = len(origin.connections), list(origin.requests)
        require(accepts == expected_gets and [r["path"] for r in gets] == ["/owner.bin"] * expected_gets,
                "Unexpected origin connection or request replay")
        outcome.update(origin_accepts=accepts, origin_gets=gets)
        return outcome


def check(hysteria, bundle):
    scripts = {role: bundle / f"mist-{role}.pyz" for role in ("init", "exit", "client")}
    require(all(p.is_file() for p in scripts.values()), "Missing packaged Mist entry point")
    require(hysteria.is_file(), "Hysteria executable missing, supply --hysteria FILE")
    curl = shutil.which("curl.exe" if os.name == "nt" else "curl")
    require(curl is not None, "curl executable missing")
    cases = {fault: scenario(scripts, hysteria, curl, fault)
             for fault in ("both_client_carriers_lost", "exit_killed", "expired_exit_certificate", "managed_client_startup")}
    cases["incompatible_profile_version"] = cases["both_client_carriers_lost"].pop("unsupported_profile_versions")
    return {"passed": True, "finished_utc": datetime.now(timezone.utc).isoformat(),
            "platform": platform.system(), "python": platform.python_version(), "topology": "loopback",
            "curl_version": subprocess.check_output([curl, "--disable", "--version"], text=True, timeout=5).splitlines()[0],
            "hysteria_sha256": file_sha256(hysteria), "entry_points": "pyz",
            "entry_point_sha256": {p.name: file_sha256(p) for p in scripts.values()}, "cases": cases}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    binary = "hysteria-windows-amd64.exe" if os.name == "nt" else "hysteria-linux-amd64"
    parser.add_argument("--hysteria", type=Path, default=ROOT / ".tools" / binary)
    parser.add_argument("--bundle-dir", type=Path, default=ROOT / "dist", help="Directory with packaged Mist applications")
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
