"""Private experiment framing. A change to this layout requires a new version."""

import struct
from time import monotonic


MAX_DATA = 16 * 1024
RESUME_ALPN = "mist-lab-resume/1"
CONTROL_ALPN = "mist-lab-control/1"
_HEADER = struct.Struct("!2sBcQQQH")
_MAGIC = b"MS"
_VERSION = 0


class FrameError(ValueError):
    pass


def _check(op, size):
    if op == "T" and size == 49:  # 32-byte session token, 16-byte operation ID, 1-byte attempt
        return
    if op == "D" and size <= MAX_DATA:
        return
    if op in ("O", "R", "o", "r", "Q", "H") and size == 32:
        return
    if op in ("K", "C", "N", "P", "S", "V", "J") and size == 0:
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


def send_msg(sock, op, epoch, pos, ack, data=b""):
    _check(op, len(data))
    packet = _HEADER.pack(_MAGIC, _VERSION, op.encode("ascii"), epoch, pos, ack, len(data))
    sock.sendall(packet + data)


def recv_msg(sock):
    timeout = sock.gettimeout()
    # None and zero already mean blocking and nonblocking respectively.
    deadline = monotonic() + timeout if timeout else None
    try:
        header = _read(sock, _HEADER.size, deadline)
        magic, version, op, epoch, pos, ack, size = _HEADER.unpack(header)
        if magic != _MAGIC or version != _VERSION:
            raise FrameError("unsupported experimental framing")
        name = op.decode("ascii")
        _check(name, size)
        return name, epoch, pos, ack, _read(sock, size, deadline)
    finally:
        if deadline is not None:
            sock.settimeout(timeout)
