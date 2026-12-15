"""Serve one configured loopback TCP service through a shared Mist exit."""

import argparse
from contextlib import ExitStack
from mist_carrier_auth import carrier_runtime
from mist_config import identity_guard
from pathlib import Path
import signal
import sys
import threading
import time

from lab.session_exit import HOST
from lab.shared_exit import DEFAULT_MAX_AGE, DEFAULT_PROFILE_LIMIT, REGISTRY_GRACE, SharedExit
from mist_carriers import available_paths, carriers
from mist_config import load_exit, server_carriers
from mist_identity import active_directory
from mist_registry import RegistryBusy, load_keys


REGISTRY_POLL_SECONDS = 0.2


def _reload_registry(server, path, was_readable):
    try:
        hashes = load_keys(path)
    except RegistryBusy:
        server.registry_busy()
        if was_readable:
            print(f"mist-exit: registry busy, grants paused, established session grace={REGISTRY_GRACE}s",
                  file=sys.stderr, flush=True)
        return False
    except (OSError, ValueError):
        # A missing or malformed replacement must also terminate existing access.
        server.replace_allowed_keys(frozenset())
        if was_readable:
            print("mist-exit: all profiles disabled because the registry is unreadable or invalid",
                  file=sys.stderr, flush=True)
        return False
    server.replace_allowed_keys(hashes)
    if not was_readable:
        print("mist-exit: client registry restored", file=sys.stderr, flush=True)
    return True


def _report(server):
    # Avoid logging from handler threads or under locks. Only internal counters
    # and pseudonymous profile labels are permitted, never raw connection data.
    for (profile, event), count in server.drain_events().items():
        print(f"mist-exit: profile={profile} event={event} count={count}", file=sys.stderr, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="exit profile file")
    parser.add_argument("--hysteria", metavar="EXEC",
                        help="path to Hysteria 2 executable to run both profile carriers")
    parser.add_argument("--max-per-profile", type=int, default=DEFAULT_PROFILE_LIMIT,
                        help="session slots per credential including unused grants")
    parser.add_argument("--max-session-age", type=float, default=DEFAULT_MAX_AGE,
                        help="maximum lifetime in seconds from grant issuance")
    args = parser.parse_args(argv)
    stopped = threading.Event()

    def request_stop(signum, frame):
        stopped.set()

    stop_signals = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGBREAK"):
        stop_signals.append(signal.SIGBREAK)
    previous = {}
    resources = ExitStack()
    try:
        config = load_exit(args.config)
        resources.enter_context(identity_guard(config))
        directory = active_directory(config)
        if args.hysteria:
            server_carriers(directory, config.listen_port)
        for signum in stop_signals:
            previous[signum] = signal.signal(signum, request_stop)
        with SharedExit(directory, listen_port=config.listen_port,
                         max_per_profile=args.max_per_profile, max_session_age=args.max_session_age,
                         origin_port=config.origin_port, access_key=config.access_key,
                         allowed_key_hashes=frozenset() if config.registry is not None else None) as server, ExitStack() as children:
            readable = True
            if config.registry is not None:
                readable = _reload_registry(server, config.registry, readable)
            runtime, revocations = children.enter_context(
                carrier_runtime(directory, config.listen_port, server, args.hysteria))
            paths = children.enter_context(carriers(args.hysteria, runtime, "server", stop=stopped))
            print(f"READY exit {HOST}:{server.port}", flush=True)
            next_report = time.monotonic() + 1
            try:
                while not stopped.wait(REGISTRY_POLL_SECONDS):
                    live = available_paths(paths)
                    if not server.is_alive():
                        raise RuntimeError("shared Mist listener stopped unexpectedly")
                    if config.registry is not None:
                        readable = _reload_registry(server, config.registry, readable)
                    revocations.update(live)
                    if time.monotonic() >= next_report:
                        _report(server)
                        next_report = time.monotonic() + 1
            finally:
                _report(server)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"mist-exit: {exc}", file=sys.stderr)
        return 1
    finally:
        resources.close()
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
