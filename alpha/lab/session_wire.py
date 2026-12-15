"""Private experiment framing. A change to this layout requires a new version."""

import struct
from time import monotonic


MAX_DATA = 16 * 1024
BULK_DOWN_DATA = 24 * 1024
RESUME_ALPN = "mist-lab-resume/1"
CONTROL_ALPN = "mist-lab-control/1"
STREAM_ALPN = "mist-lab-stream/1"
STREAM_CONTROL_ALPN = "mist-lab-stream-control/1"
BULK_ALPN = "mist-lab-stream-bulk/1"
BULK_CONTROL_ALPN = "mist-lab-stream-control-bulk/1"
GRANT_ALPN = "mist-alpha-grant/1"
STREAM_PROTOCOLS = (STREAM_ALPN, STREAM_CONTROL_ALPN, BULK_ALPN, BULK_CONTROL_ALPN)
CONTROL_PROTOCOLS = (CONTROL_ALPN, STREAM_CONTROL_ALPN, BULK_CONTROL_ALPN)
_HEADER = struct.Struct("!2sBcQQQH")
# Optional fresh-read limit for a complete frame in one 16 KiB TLS record.
RECORD_FIT_DATA = MAX_DATA - _HEADER.size
_MAGIC = b"MS"
_VERSION = 0


class FrameError(ValueError):
    pass


def _check(op, size, bulk_download=False):
    if op == "T" and size == 49:  # 32-byte session token, 16-byte operation ID, 1-byte attempt
        return
    if op == "D" and size <= (BULK_DOWN_DATA if bulk_download else MAX_DATA):
        return
    if op in ("O", "R", "o", "r", "I", "Q", "H") and size == 32:
        return
    if op in ("K", "C", "N", "P", "S", "V", "J", "F", "E") and size == 0:
        return
    raise FrameError("unknown operation or invalid frame size")


def _read(sock, size, deadline):
    buf = bytearray(size)
    view = memoryview(buf)
    while view:
        if deadline is not None:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("session frame read deadline exceeded")
            sock.settimeout(remaining)
        count = sock.recv_into(view)
        if not count:
            raise ConnectionError("session channel closed")
        view = view[count:]
    return bytes(buf)


def read_grant_secret(sock, deadline):
    """Read a 32-byte grant credential within one absolute monotonic deadline."""
    return _read(sock, 32, deadline)


def send_msg(sock, op, epoch, pos, ack, data=b"", *, bulk_download=False):
    _check(op, len(data), bulk_download)
    packet = _HEADER.pack(_MAGIC, _VERSION, op.encode("ascii"), epoch, pos, ack, len(data))
    sock.sendall(packet + data)


def recv_msg(sock, *, bulk_download=False):
    timeout = sock.gettimeout()
    # None and zero already mean blocking and nonblocking respectively.
    deadline = monotonic() + timeout if timeout else None
    try:
        header = _read(sock, _HEADER.size, deadline)
        magic, version, op, epoch, pos, ack, size = _HEADER.unpack(header)
        if magic != _MAGIC or version != _VERSION:
            raise FrameError("unsupported experimental framing")
        try:
            name = op.decode("ascii")
        except UnicodeDecodeError as exc:
            raise FrameError("non-ASCII frame operation") from exc
        _check(name, size, bulk_download)
        return name, epoch, pos, ack, _read(sock, size, deadline)
    finally:
        if deadline is not None:
            sock.settimeout(timeout)
