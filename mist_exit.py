"""Serve one configured loopback TCP service through a shared Mist exit."""

import argparse
from pathlib import Path
import signal
import sys
import threading

from lab.session_exit import HOST
from lab.shared_exit import SharedExit
from mist_carriers import carriers
from mist_config import load_exit


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="exit profile file")
    parser.add_argument("--hysteria", metavar="EXEC",
                        help="path to Hysteria 2 executable to run both profile carriers")
    args = parser.parse_args(argv)
    stopped = threading.Event()

    def request_stop(signum, frame):
        stopped.set()

    stop_signals = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGBREAK"):
        stop_signals.append(signal.SIGBREAK)
    previous = {}
    try:
        config = load_exit(args.config)
        for signum in stop_signals:
            previous[signum] = signal.signal(signum, request_stop)
        with (SharedExit(config.directory, listen_port=config.listen_port,
                         origin_port=config.origin_port, access_key=config.access_key) as server,
              carriers(args.hysteria, config.directory, "server", stop=stopped)):
            print(f"READY exit {HOST}:{server.port}", flush=True)
            while not stopped.wait(0.25):
                pass
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"mist-exit: {exc}", file=sys.stderr)
        return 1
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
