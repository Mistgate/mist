"""Independent Mist settings peer for the Go loopback session test."""

import socket
import struct
import sys


HEADER = struct.Struct("!BBHIQQ")
TLV = struct.Struct("!HH")
START, WELCOME, PING, PONG, BYE = 1, 3, 12, 13, 15


def frame(kind, body=b"", pos=0):
    return HEADER.pack(1, kind, len(body), 0, 1, pos) + body


def tlv(tag, value):
    return TLV.pack(tag, len(value)) + value


def check_welcome(reader):
    version, kind, size, stream, epoch, pos = HEADER.unpack(reader.read(HEADER.size))
    if (version, kind, stream, epoch, pos) != (1, WELCOME, 0, 1, 0) or size > 512:
        raise AssertionError(f"invalid WELCOME header: {version, kind, size, stream, epoch, pos}")
    body = reader.read(size)
    if len(body) != size:
        raise EOFError("truncated WELCOME")
    expected = {
        1: struct.pack("!H", 1),
        2: struct.pack("!I", 32768),
        3: struct.pack("!I", 2097152),
        4: struct.pack("!H", 48),
        5: struct.pack("!I", 1),
    }
    got = {}
    while body:
        tag, length = TLV.unpack_from(body)
        body = body[TLV.size:]
        if length > len(body) or tag in got:
            raise AssertionError(f"invalid or repeated TLV {tag}")
        if tag in expected:  # Skip GREASE.
            got[tag] = body[:length]
        body = body[length:]
    if got != expected:
        raise AssertionError(f"settings {got!r}, want {expected!r}")


def exercise(port):
    offer = (tlv(1, struct.pack("!HH", 0x0A0A, 1))
             + tlv(2, struct.pack("!I", 32768))
             + tlv(0xFAFA, b"grease")
             + tlv(3, struct.pack("!I", 2097152))
             + tlv(4, struct.pack("!H", 200))
             + tlv(5, struct.pack("!I", 0x80000001)))
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock, sock.makefile("rb") as reader:
        sock.sendall(frame(START, bytes(range(32)) + offer))
        check_welcome(reader)
        # A skipped optional frame must leave the following PING intact.
        sock.sendall(frame(0xA7, b"unknown") + frame(PING, pos=1234))
        if reader.read(HEADER.size) != frame(PONG, pos=1234):
            raise AssertionError("missing PONG after optional frame")
        sock.sendall(frame(BYE))
        if reader.read(1):
            raise AssertionError("unexpected bytes after BYE")


if __name__ == "__main__":
    exercise(int(sys.argv[1]))
    print("settings peer OK")
