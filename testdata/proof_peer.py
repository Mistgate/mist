"""Loopback interoperability client for Mist proof-v1. Fixture bindings only."""

import hmac
import socket
import struct
import sys


HEADER = struct.Struct("!BBHIQQ")
TLV = struct.Struct("!HH")
START, RESUME, WELCOME, PING, PONG, BYE = 1, 2, 3, 12, 13, 15
SESSION_ID = bytes(range(32))
SETTINGS = {
    1: struct.pack("!H", 1),
    2: struct.pack("!I", 32768),
    3: struct.pack("!I", 2097152),
    4: struct.pack("!H", 64),
    5: struct.pack("!I", 1),
}


def frame(kind, epoch, body=b"", pos=0):
    return HEADER.pack(1, kind, len(body), 0, epoch, pos) + body


def tlv(tag, value):
    return TLV.pack(tag, len(value)) + value


def request(key, kind, epoch, binding, issued, token):
    fields = b"".join(tlv(tag, value) for tag, value in SETTINGS.items())
    fields += tlv(0xFAFA, b"fixture")
    previous = struct.pack("!Q", issued)
    message = (b"mist-resume-v1" + bytes([kind, 1]) + binding
               + struct.pack("!Q", epoch) + SESSION_ID + previous + token + fields)
    proof = hmac.digest(key, message, "sha256")
    return frame(kind, epoch, SESSION_ID + tlv(8, previous + proof) + fields)


def welcome(reader, epoch):
    v, kind, n, stream, current, pos = HEADER.unpack(reader.read(HEADER.size))
    if (v, kind, stream, current, pos) != (1, WELCOME, 0, epoch, 0) or not 36 < n <= 512:
        raise AssertionError("invalid WELCOME header")
    body = reader.read(n)
    if len(body) != n or TLV.unpack_from(body) != (6, 32):
        raise AssertionError("invalid token field")
    token, body = body[4:36], body[36:]
    selected = {}
    while body:
        tag, size = TLV.unpack_from(body)
        body = body[TLV.size:]
        if size > len(body) or tag in selected or tag in (6, 8):
            raise AssertionError("invalid WELCOME settings")
        if tag in SETTINGS:
            selected[tag] = body[:size]
        body = body[size:]
    if selected != SETTINGS:
        raise AssertionError("settings changed across paths")
    return token


def exercise(port):
    # HKDF-SHA256, one output block, with the original path's binding.
    prk = hmac.digest(SESSION_ID, b"A" * 32, "sha256")
    key = hmac.digest(prk, b"mist-session-v1\x01", "sha256")
    issued, token = 0, bytes(32)
    for epoch, fixture in [(1, b"A"), (3, b"B"), (4, b"C")]:
        kind = START if issued == 0 else RESUME
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock, sock.makefile("rb") as reader:
            sock.sendall(request(key, kind, epoch, fixture * 32, issued, token))
            new_token = welcome(reader, epoch)
            if new_token == token:
                raise AssertionError("token did not rotate")
            issued, token = epoch, new_token
            sock.sendall(frame(PING, epoch, pos=42 + epoch))
            if reader.read(HEADER.size) != frame(PONG, epoch, pos=42 + epoch):
                raise AssertionError("missing PONG")
            if fixture == b"C":
                sock.sendall(frame(BYE, epoch))
                if reader.read(1):
                    raise AssertionError("unexpected bytes after BYE")


if __name__ == "__main__":
    exercise(int(sys.argv[1]))
    print("proof peer OK")
