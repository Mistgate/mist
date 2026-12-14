"""Manage the two local Hysteria processes for a standalone Mist profile."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time


def _read_output(process, marker, ready, network_timeout):
    # Drain the pipe for the entire lifetime without retaining transport logs.
    with process.stdout as output:
        for line in output:
            if marker in line:
                ready.set()
            # Only Hysteria's explicit pre-connection network timeout is eligible.
            # Credentials, certificate errors, bad configuration and unknown
            # diagnostics must all terminate startup.
            if line.rstrip().endswith(b'\tfailed to initialize client\t'
                                      b'{"error": "connect error: timeout: no recent network activity"}'):
                network_timeout.set()


def _finish(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


class CarrierPaths:
    """Polled by the owning accept loop. Existing streams keep their original path order."""

    def __init__(self, mode, processes):
        self.mode = mode
        self._active = dict(processes)

    def available(self):
        for label, process in tuple(self._active.items()):
            code = process.poll()
            if code is not None:
                del self._active[label]
                print(f"DEGRADED {self.mode} unavailable={label} reason=carrier_exited code={code}",
                      file=sys.stderr, flush=True)
        if not self._active:
            raise RuntimeError(f"all managed Hysteria {self.mode} paths exited")
        return tuple(self._active)


def available_paths(paths):
    """Unmanaged paths have no child process to supervise."""
    return paths.available() if isinstance(paths, CarrierPaths) else paths


@contextmanager
def carriers(executable, directory, mode, *, stop=None):
    if not executable:
        yield ("A", "B")
        return
    if mode not in ("server", "client"):
        raise ValueError("unknown Hysteria mode")
    located = shutil.which(os.fspath(executable))
    if located is None:
        raise ValueError("Hysteria executable missing; pass an executable path to --hysteria")
    binary = Path(located).resolve(strict=True)
    marker = b"server up and running" if mode == "server" else b"TCP forwarding listening"
    with ExitStack() as stack:
        active = {}
        for label in ("A", "B"):
            config = f"hysteria-{label.lower()}.json"
            if not (directory / config).is_file():
                raise ValueError(f"profile lacks {config}")
            process = subprocess.Popen(
                [str(binary), mode, "-c", config], cwd=directory,
                env={**os.environ, "HYSTERIA_DISABLE_UPDATE_CHECK": "1", "HYSTERIA_LOG_LEVEL": "info"},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            ready = threading.Event()
            network_timeout = threading.Event()
            reader = threading.Thread(target=_read_output, args=(process, marker, ready, network_timeout), daemon=True)
            # ExitStack calls callbacks in reverse, so terminate before joining.
            stack.callback(lambda t=reader: t.join(timeout=2) if t.ident is not None else None)
            stack.callback(_finish, process)
            reader.start()
            deadline = time.monotonic() + 15
            while not ready.wait(0.05):
                if process.poll() is not None:
                    reader.join(timeout=2)
                    if mode == "client" and network_timeout.is_set():
                        break
                    raise RuntimeError(f"Hysteria {mode} {label} exited during startup (code {process.returncode}); check {config} and connectivity")
                if stop is not None and stop.is_set():
                    raise RuntimeError("carrier startup interrupted")
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Hysteria {mode} {label} startup timed out")
            if ready.is_set():
                active[label] = process
                print(f"READY carrier {mode} {label} pid={process.pid}", flush=True)
        if not active:
            raise RuntimeError("both Hysteria client paths are unavailable")
        if any(process.poll() is not None for process in active.values()):
            raise RuntimeError(f"Hysteria {mode} exited before Mist startup completed")
        if len(active) == 1:
            only = next(iter(active))
            missing = "B" if only == "A" else "A"
            print(f"DEGRADED client active={only} unavailable={missing} reason=carrier_connect_timeout", flush=True)
        yield CarrierPaths(mode, active)
