"""Manage the two local Hysteria processes for a standalone Mist profile."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time


def _read_output(process, marker, ready):
    # Drain the pipe for the entire lifetime without retaining transport logs.
    with process.stdout as output:
        for line in output:
            if marker in line:
                ready.set()


def _finish(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


@contextmanager
def carriers(executable, directory, mode, *, stop=None):
    if not executable:
        yield
        return
    if mode not in ("server", "client"):
        raise ValueError("unknown Hysteria mode")
    located = shutil.which(os.fspath(executable))
    if located is None:
        raise ValueError("Hysteria executable missing; pass an executable path to --hysteria")
    binary = Path(located).resolve(strict=True)
    marker = b"server up and running" if mode == "server" else b"TCP forwarding listening"
    with ExitStack() as stack:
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
            reader = threading.Thread(target=_read_output, args=(process, marker, ready), daemon=True)
            # ExitStack calls callbacks in reverse, so terminate before joining.
            stack.callback(lambda t=reader: t.join(timeout=2) if t.ident is not None else None)
            stack.callback(_finish, process)
            reader.start()
            deadline = time.monotonic() + 15
            while not ready.wait(0.05):
                if process.poll() is not None:
                    raise RuntimeError(f"Hysteria {mode} {label} exited during startup (code {process.returncode}); check {config} and connectivity")
                if stop is not None and stop.is_set():
                    raise RuntimeError("carrier startup interrupted")
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Hysteria {mode} {label} startup timed out")
            print(f"READY carrier {mode} {label} pid={process.pid}", flush=True)
        yield
