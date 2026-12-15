"""Per-profile auth for the two local, supervised Hysteria processes."""
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import hmac
import json
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time

from mist_config import ProfileSecret, private_file, server_carriers


HOST = "127.0.0.1"


def _id(digest):
    return sha256(b"mist-carrier-id\0" + digest).hexdigest()


class _LocalAuth(HTTPServer):
    def handle_error(self, request, client_address):
        # Do not let http.server log requests containing credentials.
        pass


class _Request(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(0.5)
        super().setup()

    def log_message(self, *args):
        pass

    def do_POST(self):
        result = {"ok": False}
        seed = self.server.routes.get(self.path)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if seed is not None and 0 < n <= 2048 and "Transfer-Encoding" not in self.headers:
                payload = json.loads(self.rfile.read(n))
                raw = payload.get("auth") if isinstance(payload, dict) else None
                if isinstance(raw, str) and len(raw) == 64 and raw.isascii():
                    provider = self.server.provider
                    for digest in provider.allowed_keys():
                        if hmac.compare_digest(seed.password(digest), raw) and provider.key_enabled(digest):
                            result = {"ok": True, "id": _id(digest)}
                            break
        except (ValueError, RecursionError, OSError):
            pass
        data = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Revocations:
    def __init__(self, server):
        self.server = server
        self.endpoints = {}
        self.previous = server.allowed_keys()
        self.pending = {}
        self.last = 0

    def update(self, live):
        if not self.endpoints:
            return
        current = self.server.allowed_keys()
        now = time.monotonic()
        # A late auth reply may arrive after the initial kick. Keep invalid IDs
        # on the list briefly, independently of Mist's own immediate revocation.
        for digest in self.previous - current:
            self.pending[_id(digest)] = now + 5
        for digest in current - self.previous:
            self.pending.pop(_id(digest), None)
        changed = current != self.previous
        self.previous = current
        if not self.pending or (not changed and now < self.last + 0.5):
            return
        self.last = now
        for label in live:
            port, secret = self.endpoints[label]
            api = HTTPConnection(HOST, port, timeout=0.25)
            try:
                api.request("POST", "/kick", json.dumps(list(self.pending)),
                            {"Authorization": secret, "Content-Type": "application/json"})
                with api.getresponse() as r:
                    if not 200 <= r.status < 300:
                        raise RuntimeError("Hysteria did not accept profile revocation")
            except (OSError, HTTPException):
                if min(self.pending.values()) <= now:
                    raise RuntimeError("cannot confirm Hysteria revocation") from None
                return
            finally:
                api.close()
        self.pending = {k: v for k, v in self.pending.items() if v > now}


@contextmanager
def carrier_runtime(directory, port, server, managed):
    """Render temporary server configs only after strict validation of the templates."""
    revocations = Revocations(server)
    if not managed:
        yield directory, revocations
        return
    templates = {}
    entries = server_carriers(directory, port, templates=templates)
    if not isinstance(entries[0][1], ProfileSecret):
        yield directory, revocations
        return
    with tempfile.TemporaryDirectory(prefix="mist-auth-") as tmp, _LocalAuth((HOST, 0), _Request) as auth:
        auth.provider = server
        auth.routes = {}
        runtime = Path(tmp)
        with ExitStack() as ports:
            for label, (_, seed) in zip(("A", "B"), entries, strict=True):
                name = f"hysteria-{label.lower()}.json"
                config = templates[label]
                route = "/" + secrets.token_hex(24)
                auth.routes[route] = seed
                config["auth"] = {"type": "http", "http": {"url": f"http://{HOST}:{auth.server_port}{route}"}}
                reservation = ports.enter_context(socket.create_server((HOST, 0)))
                stats = reservation.getsockname()[1], secrets.token_hex(32)
                revocations.endpoints[label] = stats
                config["trafficStats"] = {"listen": f"{HOST}:{stats[0]}", "secret": stats[1]}
                for key, file in config["tls"].items():
                    config["tls"][key] = str(directory / file)
                with private_file(runtime / name) as f:
                    f.write(json.dumps(config).encode())
        worker = threading.Thread(target=auth.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        try:
            yield runtime, revocations
        finally:
            auth.shutdown()
            worker.join()
