"""Stage exit identities and refresh the public trust in an existing Mist client profile."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import sys
import tempfile
import time
import threading
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo

from mist_config import _unique_keys, load_client, load_exit, port_number


_activation = threading.Lock()
ORIGINAL = "original"
CERTIFICATES = ("server.crt", "carrier.crt")
MAX_CERT = 8192
MAX_UPDATE = 2 * MAX_CERT + 1024
MAX_CONFIG = 32 * 1024


def _read(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds its size limit")
    return data


def _json(data):
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_keys)


def _generation(value):
    if value != ORIGINAL and (not isinstance(value, str) or not re.fullmatch("[0-9a-f]{32}", value)):
        raise ValueError("invalid identity generation")
    return value


def _state(data):
    if not isinstance(data, dict) or set(data) != {"generation", "revision"}:
        raise ValueError("invalid identity state")
    _generation(data["generation"])
    if type(data["revision"]) is not int or data["revision"] < 0:
        raise ValueError("invalid identity revision")
    return data


def _active(db, directory, *, initialize=False):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='active_identity'").fetchone():
        if os.path.lexists(directory / "identities"):
            raise ValueError("identity selection missing; restore the registry matching this exit")
        if initialize:
            db.execute("""CREATE TABLE active_identity (
                id INTEGER PRIMARY KEY CHECK(id=1), generation TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK(revision >= 0))""")
            db.execute("INSERT INTO active_identity VALUES (1, ?, 0)", (ORIGINAL,))
        return {"generation": ORIGINAL, "revision": 0}
    rows = db.execute("SELECT id, generation, revision FROM active_identity LIMIT 2").fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise ValueError("invalid active identity in registry")
    return _state({"generation": rows[0][1], "revision": rows[0][2]})


def _directory(config, generation):
    if _generation(generation) == ORIGINAL:
        return config.directory
    path = config.directory / "identities" / generation
    if path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError("invalid identity directory")
    return path


def active_directory(config):
    """Snapshot one generation for both TLS layers. The registry stays in config.directory."""
    from mist_registry import _connection, _check_version

    if config.registry is None:
        return config.directory
    with _connection(config.registry) as db:
        _check_version(db)
        return _directory(config, _active(db, config.directory)["generation"])


def _managed(config):
    if config.registry is None:
        raise ValueError("first upgrade the legacy exit using mist-init --upgrade-exit")


def _output(path, source):
    path = Path(path).absolute()
    if os.path.lexists(path):
        raise ValueError("output already exists; choose a new path")
    if path.resolve().is_relative_to(source):
        raise ValueError("choose an output outside the source profile")
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _certificate_info(pem):
    # Accept exactly one public PEM object. OpenSSL alone accepts trailing objects.
    if len(pem) > MAX_CERT:
        raise ValueError("expected a single PEM public certificate")
    normalized = pem.replace(b"\r\n", b"\n")
    der = ssl.PEM_cert_to_DER_cert(normalized.decode("ascii"))
    if normalized != ssl.DER_cert_to_PEM_cert(der).encode("ascii"):
        raise ValueError("expected a single PEM public certificate")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cadata=der)
    if tls.get_ca_certs(binary_form=True) != [der]:
        raise ValueError("expected exactly one Mist public CA certificate")
    cert, = tls.get_ca_certs()
    if cert["issuer"] != cert["subject"] or ("DNS", "localhost") not in cert.get("subjectAltName", ()):
        raise ValueError("expected a self-issued certificate for localhost")
    return der, cert


def _validate_certs(certs):
    parsed = [_certificate_info(certs[name]) for name in CERTIFICATES]
    now = time.time()
    for _, cert in parsed:
        if not ssl.cert_time_to_seconds(cert["notBefore"]) <= now < ssl.cert_time_to_seconds(cert["notAfter"]):
            raise ValueError("certificate is outside its validity period")
    if parsed[0][0] == parsed[1][0]:
        raise ValueError("Mist and carrier certificates must be different")


def _archive(certs):
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        for name in CERTIFICATES:
            item = ZipInfo(name)
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            archive.writestr(item, certs[name])
    return data.getvalue()


def _unpack(path, digest):
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
        raise ValueError("supply the 64-character SHA-256 from the exit operator")
    data = _read(path, MAX_UPDATE)
    if not hmac.compare_digest(sha256(data).hexdigest(), digest.lower()):
        raise ValueError("public update SHA-256 mismatch")
    try:
        with ZipFile(io.BytesIO(data)) as archive:
            if archive.namelist() != list(CERTIFICATES):
                raise ValueError("invalid public update members")
            certs = {}
            for item in archive.infolist():
                if (item.compress_type != ZIP_STORED or item.flag_bits
                        or not 0 < item.file_size == item.compress_size <= MAX_CERT):
                    raise ValueError("invalid public update entry")
                certs[item.filename] = archive.read(item)
    except BadZipFile as exc:
        raise ValueError("invalid public update ZIP") from exc
    # Both producer and receiver use this exact two-entry format. This also rules
    # out hidden members, comments, extra fields and bytes after the central directory.
    if data != _archive(certs):
        raise ValueError("unexpected data in public update ZIP")
    _validate_certs(certs)
    return certs


def _validate_server(directory, exit_port):
    from mist_config import server_carriers

    server_carriers(directory, exit_port)
    certs = {name: _read(directory / name, MAX_CERT) for name in CERTIFICATES}
    _validate_certs(certs)
    for name in CERTIFICATES:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # This also rejects a mismatched private key before changing the active identity.
        tls.load_cert_chain(directory / name, (directory / name).with_suffix(".key"), password="")
    return certs


def _sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _write(path, data):
    from mist_config import private_file
    with private_file(path) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def prepare(config, output):
    from lab.certs import make_cert
    from mist_init import publish_directory
    from mist_registry import _check_version, _connection

    _managed(config)
    output = _output(output, config.directory)
    with _connection(config.registry, write=True) as db:
        _check_version(db)
        parent = _active(db, config.directory, initialize=True)
    source = _directory(config, parent["generation"])
    generations = config.directory / "identities"
    generations.mkdir(mode=0o700, exist_ok=True)
    if generations.resolve(strict=True) != generations:
        raise ValueError("invalid identities directory")
    _sync_directory(config.directory)
    generation = secrets.token_hex(16)
    destination = generations / generation
    with tempfile.TemporaryDirectory(prefix=".prepare-", dir=generations) as tmp:
        stage = Path(tmp) / "identity"
        stage.mkdir(mode=0o700)
        make_cert(stage, days=30, profile_ca=True)
        cert, key = make_cert(tmp, days=30, profile_ca=True)
        cert.rename(stage / "carrier.crt")
        key.rename(stage / "carrier.key")
        for label in ("a", "b"):
            name = f"hysteria-{label}.json"
            _write(stage / name, _read(source / name, MAX_CONFIG))
        _write(stage / "parent.json", json.dumps(parent).encode("ascii"))
        for name in ("server.key", "carrier.key", *CERTIFICATES):
            (stage / name).chmod(0o600)
            with (stage / name).open("r+b") as f:
                os.fsync(f.fileno())
        data = _archive(_validate_server(stage, config.listen_port))
        _sync_directory(stage)
        with tempfile.TemporaryDirectory(prefix=".mist-update-", dir=output.parent) as public_tmp, ExitStack() as cleanup:
            public_zip = Path(public_tmp) / "update.zip"
            _write(public_zip, data)
            # Activation and issuing share this transaction lock. The public
            # file and private directory are complete when either becomes visible.
            with _connection(config.registry, write=True) as db:
                _check_version(db)
                if _active(db, config.directory) != parent:
                    raise ValueError("exit identity changed during preparation; prepare again")
                publish_directory(stage, destination)
                cleanup.callback(shutil.rmtree, destination)
                _sync_directory(generations)
                if os.name == "nt":
                    public_zip.rename(output)  # Windows rename never replaces a file.
                else:
                    os.link(public_zip, output)
                cleanup.callback(output.unlink)
                _sync_directory(output.parent)
            cleanup.pop_all()
    return {"generation": generation, "sha256": sha256(data).hexdigest(), "output": str(output)}





def activate(config, generation, *, rollback=False):
    from mist_config import identity_guard
    with _activation, identity_guard(config):
        return _activate(config, generation, rollback=rollback)


def _activate(config, generation, *, rollback=False):
    from mist_registry import _check_version, _connection

    _managed(config)
    _generation(generation)
    with _connection(config.registry, write=True) as db:
        _check_version(db)
        active = _active(db, config.directory)
        directory = _directory(config, generation)
        _validate_server(directory, config.listen_port)
        if active["generation"] != generation:
            if rollback:
                previous = _directory(config, active["generation"])
                if previous == config.directory or _state(_json(_read(previous / "parent.json", 512)))["generation"] != generation:
                    raise ValueError("rollback requires the immediate parent of the active generation")
            elif generation == ORIGINAL or _state(_json(_read(directory / "parent.json", 512))) != active:
                raise ValueError("stale generation; prepare again or use --rollback to return to its parent")
            active = {"generation": generation, "revision": active["revision"] + 1}
            db.execute("UPDATE active_identity SET generation=?, revision=? WHERE id=1",
                       (generation, active["revision"]))
    return {**active, "directory": str(directory)}


def _client_carrier(data, port):
    from mist_init import server_address

    cfg = _json(data)
    if (not isinstance(cfg, dict) or set(cfg) != {"server", "auth", "tls", "tcpForwarding"}
            or cfg["tls"] != {"sni": "localhost", "ca": "carrier.crt"}
            or not isinstance(cfg["auth"], str) or not cfg["auth"] or not isinstance(cfg["server"], str)):
        raise ValueError("invalid client carrier configuration")
    address, _, udp = cfg["server"].rpartition(":")
    try:
        server_address(address)
    except ValueError as exc:
        raise ValueError("invalid client carrier server address") from exc
    if not re.fullmatch("[0-9]{1,5}", udp):
        raise ValueError("invalid client carrier UDP port")
    port_number(int(udp))
    forwards = cfg["tcpForwarding"]
    if (not isinstance(forwards, list) or len(forwards) != 1 or not isinstance(forwards[0], dict)
            or set(forwards[0]) != {"listen", "remote"} or forwards[0]["listen"] != f"127.0.0.1:{port}"):
        raise ValueError("invalid client carrier forwarding configuration")
    remote = forwards[0]["remote"]
    match = isinstance(remote, str) and re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", remote)
    if not match:
        raise ValueError("invalid client carrier forwarding destination")
    return port_number(int(match[1]))


def refresh(config_path, update, digest, output):
    from mist_init import publish_directory

    config_path = Path(config_path).resolve(strict=True)
    certs = _unpack(Path(update), digest)
    output = _output(output, config_path.parent)
    with tempfile.TemporaryDirectory(prefix=".mist-refresh-", dir=output.parent) as tmp:
        stage = Path(tmp) / "client"
        stage.mkdir(mode=0o700)
        _write(stage / "mist.json", _read(config_path, MAX_CONFIG))
        config = load_client(stage / "mist.json")
        ports = []
        for label, port in (("a", config.entry_a), ("b", config.entry_b)):
            name = f"hysteria-{label}.json"
            data = _read(config_path.parent / name, MAX_CONFIG)
            ports.append(_client_carrier(data, port))
            _write(stage / name, data)
        if ports[0] != ports[1]:
            raise ValueError("client carriers forward to different exit ports")
        for name, pem in certs.items():
            _write(stage / name, pem)
        _sync_directory(stage)
        publish_directory(stage, output)
        try:
            _sync_directory(output.parent)
        except BaseException:
            shutil.rmtree(output)
            raise
    return {"output": str(output), "sha256": digest.lower()}


def status(config):
    """Report both selected certificates' validity without loading either private key."""
    from mist_registry import _check_version, _connection

    if config.registry is None:
        selected = {"generation": ORIGINAL, "revision": 0}
    else:
        with _connection(config.registry) as db:
            _check_version(db)
            selected = _active(db, config.directory)
    directory = _directory(config, selected["generation"])
    certificates = {}
    now = time.time()
    for name in CERTIFICATES:
        der, details = _certificate_info(_read(directory / name, MAX_CERT))
        start = ssl.cert_time_to_seconds(details["notBefore"])
        end = ssl.cert_time_to_seconds(details["notAfter"])
        validity = "valid"
        if now < start:
            validity = "not_yet_valid"
        elif now >= end:
            validity = "expired"
        certificates[name] = {
            "not_before_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)),
            "not_after_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(end)),
            "sha256_der": sha256(der).hexdigest(),
            "status": validity,
        }
    return {**selected, "certificates": certificates}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("prepare", help="stage fresh 30-day keys and export a public update")
    use = commands.add_parser("activate", help="select the exit identity for the next restart")
    renew = commands.add_parser("refresh", help="copy a client profile with updated public certificates")
    inspect = commands.add_parser("status", help="show the selected public certificates, fingerprints and UTC validity")
    for cmd in (prep, use, renew, inspect):
        cmd.add_argument("--config", type=Path, required=True)
    for cmd in (prep, renew):
        cmd.add_argument("--output", type=Path, required=True)
    use.add_argument("--generation", required=True)
    use.add_argument("--rollback", action="store_true", help="return to the immediate parent")
    renew.add_argument("--update", type=Path, required=True)
    renew.add_argument("--sha256", required=True, help="digest received from the exit operator over an authenticated channel")
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            result = prepare(load_exit(args.config), args.output)
        elif args.command == "activate":
            result = activate(load_exit(args.config), args.generation, rollback=args.rollback)
        elif args.command == "status":
            result = status(load_exit(args.config))
        else:
            result = refresh(args.config, args.update, args.sha256, args.output)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"mist-identity: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
