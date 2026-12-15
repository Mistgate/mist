"""Serve local TCP applications through two configured Mist entry forwards."""

import argparse
import signal
import socket
import ssl
import sys
import threading
import time

from lab.session_client import SessionClient, _remaining, _tls_context
from lab.session_wire import GRANT_ALPN, read_grant_secret
from mist_carriers import available_paths, carriers
from mist_config import load_client


HOST = "127.0.0.1"
MAX_APPLICATIONS = 32
GRANT_TIMEOUT = 3.0
PATH_COOLDOWN = 10.0
_log_lock = threading.Lock()


class _UnsupportedGrantProtocol(ssl.SSLError):
    """The exit completed TLS without negotiating the required grant protocol."""


class _PathHealth:
    """Short-lived hints shared by local sessions of one client profile."""

    def __init__(self):
        self._lock = threading.Lock()
        self._retry_after = {}

    def failed(self, path):
        with self._lock:
            self._retry_after[path] = time.monotonic() + PATH_COOLDOWN

    def order(self, paths):
        # Stable ordering restores the configured primary after cooldown.
        # No path is removed; even a recently failed path may be the only one.
        with self._lock:
            now = time.monotonic()
            return tuple(sorted(paths, key=lambda p: max(now, self._retry_after.get(p, 0))))


def _failure_fields(error, phase):
    fields = {"reason": type(error).__name__}
    if isinstance(error, ssl.SSLCertVerificationError):
        code = getattr(error, "verify_code", None)
        if type(code) is int:
            fields["verify_code"] = code
            if code == 10:  # OpenSSL X509_V_ERR_CERT_HAS_EXPIRED
                fields["certificate"] = "expired"
    elif phase == "grant" and isinstance(error, ssl.SSLError):
        # Some TLS servers send an alert instead of completing the handshake without ALPN.
        if isinstance(error, _UnsupportedGrantProtocol) or getattr(error, "reason", None) in (
            "NO_APPLICATION_PROTOCOL", "TLSV1_ALERT_NO_APPLICATION_PROTOCOL",
        ):
            fields.update(reason="SSLError", alpn="unsupported_grant_protocol")
    return fields


def _log(session_id, event, **fields):
    parts = [f"session={session_id}", f"event={event}"]
    parts.extend(f"{key}={value}" for key, value in fields.items())
    with _log_lock:
        print(" ".join(parts), file=sys.stderr, flush=True)


def _request_grant(config, context, paths=("A", "B"), *, stop_event=None, health=None):
    ports = {"A": config.entry_a, "B": config.entry_b}
    for path in paths:
        deadline = time.monotonic() + GRANT_TIMEOUT
        try:
            with socket.create_connection((HOST, ports[path]), _remaining(deadline)) as raw:
                raw.settimeout(_remaining(deadline))
                channel = context.wrap_socket(raw, server_hostname="localhost")
        except (ConnectionError, TimeoutError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
            if health is not None:
                health.failed(path)
            if path == paths[-1] or (stop_event is not None and stop_event.is_set()):
                raise
            continue
        # After authentication starts, a closed connection is indistinguishable
        # from a denied grant or a lost reply. Never request a second token.
        with channel:
            if channel.selected_alpn_protocol() != GRANT_ALPN:
                raise _UnsupportedGrantProtocol("exit did not negotiate grant protocol")
            channel.settimeout(_remaining(deadline))
            channel.sendall(config.access_key)
            return read_grant_secret(channel, deadline), path


def _serve_application(app, session_id, config, grant_tls, stop_event, paths=("A", "B"), health=None):
    with app:
        phase = "grant"
        try:
            if health is not None:
                paths = health.order(paths)
            token, initial_path = _request_grant(config, grant_tls, paths, stop_event=stop_event, health=health)
            phase = "session"
            ports = {"A": config.entry_a, "B": config.entry_b}
            order = (initial_path, *(path for path in paths if path != initial_path))

            def on_path_event(name, epoch):
                path = order[epoch - 1]
                if health is not None and name == "path_failed":
                    health.failed(path)
                _log(session_id, name, path=path)

            client = SessionClient(tuple(ports[path] for path in order), config.directory, token)
            client.run_socket(app, stop_event=stop_event, on_path_event=on_path_event)
        except (ValueError, OSError) as exc:
            if not stop_event.is_set():
                _log(session_id, "terminal", result="failed", phase=phase, **_failure_fields(exc, phase))
                return
        _log(session_id, "terminal", result="stopped" if stop_event.is_set() else "closed")


def serve(config, stop_event=None, *, paths=("A", "B")):
    """Listen until stop_event is set, then close active sessions and join workers."""
    if stop_event is None:
        stop_event = threading.Event()
    grant_tls = _tls_context(config.directory, [GRANT_ALPN])
    health = _PathHealth()
    workers = set()
    session_id = 0
    try:
        with socket.create_server((HOST, config.listen_port), backlog=MAX_APPLICATIONS) as listener:
            listener.settimeout(0.2)
            print(f"READY client {HOST}:{listener.getsockname()[1]}", flush=True)
            while not stop_event.is_set():
                try:
                    app, _ = listener.accept()
                except TimeoutError:
                    available_paths(paths)
                    continue
                try:
                    live = available_paths(paths)
                except RuntimeError:
                    app.close()
                    raise
                session_id += 1
                workers = {worker for worker in workers if worker.is_alive()}
                if len(workers) >= MAX_APPLICATIONS:
                    app.close()
                    _log(session_id, "terminal", result="rejected", reason="capacity")
                    continue
                worker = threading.Thread(
                    target=_serve_application, args=(app, session_id, config, grant_tls, stop_event, live, health),
                    name=f"mist-client-{session_id}",
                )
                try:
                    worker.start()
                except BaseException:
                    app.close()
                    raise
                workers.add(worker)
    finally:
        stop_event.set()
        for worker in workers:
            worker.join()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="path to a client profile JSON")
    parser.add_argument("--hysteria", metavar="EXEC", help="Hysteria 2 executable for the two entry forwards")
    args = parser.parse_args(argv)
    stop_event = threading.Event()

    def stop(signum, frame):
        stop_event.set()

    previous = {}
    try:
        config = load_client(args.config)
        from mist_config import warn_expiry
        warn_expiry(config.directory)
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            if hasattr(signal, name):
                signum = getattr(signal, name)
                previous[signum] = signal.signal(signum, stop)
        with carriers(args.hysteria, config.directory, "client", stop=stop_event) as paths:
            serve(config, stop_event, paths=paths)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"mist-client: {exc}", file=sys.stderr)
        return 1
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
