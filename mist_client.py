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
from mist_carriers import carriers
from mist_config import load_client


HOST = "127.0.0.1"
MAX_APPLICATIONS = 32
GRANT_TIMEOUT = 3.0
_log_lock = threading.Lock()


def _log(session_id, event, **fields):
    parts = [f"session={session_id}", f"event={event}"]
    parts.extend(f"{key}={value}" for key, value in fields.items())
    with _log_lock:
        print(" ".join(parts), file=sys.stderr, flush=True)


def _request_grant(config, context):
    deadline = time.monotonic() + GRANT_TIMEOUT
    with socket.create_connection((HOST, config.entry_a), _remaining(deadline)) as raw:
        raw.settimeout(_remaining(deadline))
        with context.wrap_socket(raw, server_hostname="localhost") as channel:
            if channel.selected_alpn_protocol() != GRANT_ALPN:
                raise ssl.SSLError("exit did not negotiate grant protocol")
            channel.settimeout(_remaining(deadline))
            channel.sendall(config.access_key)
            return read_grant_secret(channel, deadline)


def _serve_application(app, session_id, config, grant_tls, stop_event):
    def on_path_event(name, epoch):
        _log(session_id, name, path="A" if epoch == 1 else "B")

    with app:
        phase = "grant"
        try:
            token = _request_grant(config, grant_tls)
            phase = "session"
            client = SessionClient((config.entry_a, config.entry_b), config.directory, token)
            client.run_socket(app, stop_event=stop_event, on_path_event=on_path_event)
        except (ValueError, OSError) as exc:
            if not stop_event.is_set():
                _log(session_id, "terminal", result="failed", phase=phase, reason=type(exc).__name__)
                return
        _log(session_id, "terminal", result="stopped" if stop_event.is_set() else "closed")


def serve(config, stop_event=None):
    """Listen until stop_event is set, then close active sessions and join workers."""
    if stop_event is None:
        stop_event = threading.Event()
    grant_tls = _tls_context(config.directory, [GRANT_ALPN])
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
                    continue
                session_id += 1
                workers = {worker for worker in workers if worker.is_alive()}
                if len(workers) >= MAX_APPLICATIONS:
                    app.close()
                    _log(session_id, "terminal", result="rejected", reason="capacity")
                    continue
                worker = threading.Thread(
                    target=_serve_application, args=(app, session_id, config, grant_tls, stop_event),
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
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            if hasattr(signal, name):
                signum = getattr(signal, name)
                previous[signum] = signal.signal(signum, stop)
        with carriers(args.hysteria, config.directory, "client", stop=stop_event):
            serve(config, stop_event)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"mist-client: {exc}", file=sys.stderr)
        return 1
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
