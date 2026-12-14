"""Independent Mist v1 peer for the Go test. Local, pre-authenticated paths only."""

import io
import json
from pathlib import Path
import socket
import struct
import sys


HEADER = struct.Struct("!BBHIQQ")
NAMES = ("", "START", "RESUME", "WELCOME", "REJECT", "OPEN", "OPENED",
         "DATA", "ACK", "FIN", "RESET", "CLOSED", "PING", "PONG", "PACKET", "BYE")
TICKET = bytes(range(32))
PREFIX = bytes(range(42))
REQUEST = PREFIX + b"abc"
STREAM = 7


def encode(name, epoch, stream=0, pos=0, body=b""):
    return HEADER.pack(1, NAMES.index(name), len(body), stream, epoch, pos) + body


def receive(read):
    version, kind, size, stream, epoch, pos = HEADER.unpack(read(HEADER.size))
    if version != 1 or not 1 <= kind < len(NAMES) or size > 16384:
        raise ValueError("invalid v1 frame")
    return NAMES[kind], epoch, stream, pos, read(size)


def check_vectors():
    vectors = json.loads(Path(__file__).with_name("v1_frames.json").read_text("ascii"))
    for v in vectors:
        expected = v["name"], v["epoch"], v["id"], v["pos"], bytes.fromhex(v["body"])
        raw = bytes.fromhex(v["wire"])
        if encode(*expected) != raw or receive(io.BytesIO(raw).read) != expected:
            raise AssertionError(v["name"])


def read_frame(sock):
    def exact(n):
        buf = bytearray()
        while len(buf) < n:
            block = sock.recv(n - len(buf))
            if not block:
                raise EOFError("unexpected path loss")
            buf.extend(block)
        return bytes(buf)
    return receive(exact)


def expect(sock, name, epoch, stream=0, pos=0):
    got = read_frame(sock)
    if got != (name, epoch, stream, pos, b""):
        raise AssertionError(f"expected {name}, got {got!r}")


def recover_echo(sock, epoch):
    """ACKs may interleave with data, and TCP may split the reply anywhere."""
    echoed = bytearray()
    last_ack = 0
    for _ in range(64):
        name, current, stream, pos, body = read_frame(sock)
        if current != epoch or stream != STREAM:
            raise AssertionError("reply from another epoch or stream")
        if name == "ACK" and not body and last_ack <= pos <= len(REQUEST):
            last_ack = pos
        elif name == "DATA" and pos == len(echoed) and body:
            echoed.extend(body)
        elif name == "FIN" and not body and pos == len(REQUEST):
            if echoed != REQUEST or last_ack != len(REQUEST):
                raise AssertionError("missing bytes, duplicate bytes or incomplete ACK")
            return
        else:
            raise AssertionError(f"unexpected {name} at {pos}")
    raise AssertionError("missing FIN")


def exercise(port):
    def path():
        return socket.create_connection(("127.0.0.1", port), timeout=3)

    with path() as a:
        start = encode("START", 1, body=TICKET)
        a.sendall(start[:5])
        a.sendall(start[5:])
        expect(a, "WELCOME", 1)
        a.sendall(encode("OPEN", 1, STREAM, body=b"\x01example.org:443"))
        expect(a, "OPENED", 1, STREAM)
        a.sendall(encode("DATA", 1, STREAM, 0, PREFIX))
        expect(a, "ACK", 1, STREAM, len(PREFIX))
        # Disconnect after the server consumed the prefix. Replay as if its ACK was lost.

    with path() as b:
        b.sendall(encode("RESUME", 2, body=TICKET))
        expect(b, "WELCOME", 2)
        expect(b, "OPENED", 2, STREAM)
        b.sendall(encode("DATA", 2, STREAM, 0, PREFIX)
                  + encode("DATA", 2, STREAM, 42, b"abc")
                  + encode("FIN", 2, STREAM, len(REQUEST)))
        # The origin cannot echo anything until it sees a real TCP half-close.
        recover_echo(b, 2)
        # Discard this reply and leave the downstream bytes unacknowledged.

    with path() as c:
        c.sendall(encode("RESUME", 3, body=TICKET))
        expect(c, "WELCOME", 3)
        expect(c, "OPENED", 3, STREAM)
        recover_echo(c, 3)
        c.sendall(encode("ACK", 3, STREAM, len(REQUEST)) + encode("BYE", 3))
        if c.recv(1):
            raise AssertionError("unexpected bytes after BYE")

    with path() as d:
        d.sendall(encode("RESUME", 4, body=TICKET))
        expect(d, "REJECT", 4, pos=3)  # expired


if __name__ == "__main__":
    check_vectors()
    exercise(int(sys.argv[1]))
    print("v1 peer OK")
