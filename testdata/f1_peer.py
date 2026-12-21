"""Independent Mist F1 wire vectors and signed peer. Only public test keys."""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile


HEADER = struct.Struct("!BBHIQQ")
START, RESUME, WELCOME, OPEN, OPENED, DATA, ACK = 1, 2, 3, 5, 6, 7, 8
PING, PONG, BYE, WINDOW = 12, 13, 15, 16
U64 = struct.Struct("!Q").pack
U32 = struct.Struct("!I").pack
U16 = struct.Struct("!H").pack
CORPUS = Path(__file__).with_name("f1_frames.json")


def fixture(label):
    return hashlib.sha256(b"Mist F1 public test fixture: " + label).digest()


class SigningKey:
    """OpenSSL 3 Ed25519. The keys are disposable deterministic test fixtures."""
    def __init__(self, openssl, folder, label):
        self.tool = openssl
        self.key = Path(folder, label)
        # PKCS#8 Ed25519 prefix followed by the 32-byte test seed.
        self.key.write_bytes(bytes.fromhex("302e020100300506032b657004220420")
                             + fixture(label.encode("ascii")))
        spki = subprocess.check_output([openssl, "pkey", "-inform", "DER", "-in",
                                        self.key, "-pubout", "-outform", "DER"])
        if len(spki) != 44 or spki[:12] != bytes.fromhex("302a300506032b6570032100"):
            raise ValueError("unexpected Ed25519 public key encoding")
        self.public = spki[12:]

    def sign(self, value):
        # OpenSSL requires a known message length for one-shot Ed25519.
        message = self.key.with_suffix(".bin")
        message.write_bytes(value)
        return subprocess.check_output([self.tool, "pkeyutl", "-sign", "-rawin", "-inkey",
                                        self.key, "-keyform", "DER", "-in", message])


def response(device, exporter):
    key_id = hashlib.sha256(device.public).hexdigest().encode("ascii")
    identity = U16(len(key_id)) + key_id
    return identity + device.sign(b"mist-pipe-v1 auth" + exporter + identity)


def mac(key, value):
    return hmac.digest(key, value, "sha256")


def session_key(session_id, binding):
    # HKDF-SHA256 with a single expand block.
    return mac(mac(session_id, binding), b"mist-session-v1\x01")


def tlv(tag, value):
    return U16(tag) + U16(len(value)) + value


def frame(kind, epoch, body=b"", stream=0, pos=0):
    return HEADER.pack(1, kind, len(body), stream, epoch, pos) + body


# Unknown version, flag and field exercise selection. RESUME repeats
# selected fields, not the offer. Unknown fields are part of the proof.
OFFER = (tlv(1, U16(0xAAAA) + U16(1)) + tlv(2, U32(32768))
         + tlv(0x21, b"test") + tlv(3, U32(2097152))
         + tlv(4, U16(200)) + tlv(5, U32(0x80000001)))
SELECT = (tlv(1, U16(1)) + tlv(2, U32(32768)) + tlv(3, U32(2097152))
          + tlv(4, U16(48)) + tlv(5, U32(1)) + tlv(0x40, b"peer"))


def request(attempt, key, binding, epoch, signed=True, issued=0, token=bytes(32), retry=False):
    kind, settings = (RESUME, SELECT) if issued else (START, OFFER)
    message = (b"mist-resume-v1" + bytes([kind, signed]) + binding + U64(epoch)
               + attempt.public + U64(issued) + token + settings)
    proof = mac(key, message)
    retry_sig = attempt.sign(b"mist-start-retry-v1" + proof) if retry else b""
    return frame(kind, epoch, attempt.public + tlv(8, U64(issued) + proof + retry_sig) + settings)


def vectors(device, attempt):
    def token(epoch):
        return mac(fixture(b"token"), b"mist-token-v1" + attempt.public + U64(epoch))

    auth = fixture(b"auth")
    frames = {
        "window": frame(WINDOW, 1, stream=7, pos=131072),
        "optional": frame(0x80, 2, b"optional", 123, 2**40 + 7),
        "optional_max": frame(0xFF, 2),
        "settings_start": frame(START, 1, bytes(range(32)) + OFFER),
        "settings_welcome": frame(WELCOME, 1, SELECT),
        "settings_resume": frame(RESUME, 2, bytes(range(32)) + SELECT),
    }
    for signed, prefix in [(False, "bearer"), (True, "device")]:
        key = session_key(attempt.public, fixture(b"A"))
        frames[prefix + "_start"] = request(attempt, key, fixture(b"A"), 1, signed)
        issued = 1
        if signed:
            # First WELCOME lost, retry START with a fresh binding.
            issued = 2
            key = session_key(attempt.public, fixture(b"B"))
            frames["device_retry"] = request(attempt, key, fixture(b"B"), 2, retry=True)

        frames[prefix + "_welcome"] = frame(WELCOME, issued, tlv(6, token(issued)) + SELECT)
        frames[prefix + "_resume"] = request(attempt, key, fixture(b"C"), 5, signed,
                                             issued, token(issued))
    frames["rotated_welcome"] = frame(WELCOME, 5, tlv(6, token(5)) + SELECT)
    return {
        "device": device.public.hex(),
        "challenge": (b"\x01" + fixture(b"nonce")).hex(),
        "response": response(device, auth).hex(),
        "wire": {name: data.hex() for name, data in frames.items()},
    }


# Only the TLS/HTTP2 transport runs in Go. Private stdio operations open
# a stream, forward arbitrary bytes and read an exact count respectively.
def send(data):
    sys.stdout.buffer.write(b"W" + U16(len(data)) + data)
    sys.stdout.buffer.flush()


def receive(n):
    sys.stdout.buffer.write(b"R" + U16(n))
    sys.stdout.buffer.flush()
    data = sys.stdin.buffer.read(n)
    if len(data) != n:
        raise EOFError("short transport read")
    return data


def open_device(device):
    sys.stdout.buffer.write(b"O")
    sys.stdout.buffer.flush()
    # Read the raw challenge and the two 32-byte exporter outputs. Python
    # never receives any TLS traffic keys or a serialized TLS connection.
    challenge = sys.stdin.buffer.read(97)
    if len(challenge) != 97 or challenge[0] != 1:
        raise ValueError("invalid device challenge")
    send(response(device, challenge[33:65]))
    if receive(1) != b"\x01":
        raise ValueError("device authentication failed")
    return challenge[65:]


def read_frame(epoch):
    version, kind, n, stream, current, pos = HEADER.unpack(receive(HEADER.size))
    if version != 1 or current != epoch or n > 16384:
        raise ValueError("invalid frame header")
    return kind, stream, pos, receive(n) if n else b""


def welcome(epoch):
    kind, stream, pos, body = read_frame(epoch)
    if (kind, stream, pos) != (WELCOME, 0, 0) or not 36 < len(body) <= 512:
        raise ValueError("invalid WELCOME")
    if body[:4] != U16(6) + U16(32):
        raise ValueError("missing token")
    token, body = body[4:36], body[36:]
    selected = {}
    while body:
        tag, n = struct.unpack_from("!HH", body)
        body = body[4:]
        if n > len(body) or tag in selected or tag in (6, 8):
            raise ValueError("invalid selection")
        if 1 <= tag <= 5:
            selected[tag] = body[:n]
        body = body[n:]
    if selected != {1: U16(1), 2: U32(32768), 3: U32(2097152), 4: U16(48), 5: U32(1)}:
        raise ValueError("wrong negotiated settings")
    return token


def echo(epoch, offset, message):
    if offset == 0:
        send(frame(OPEN, epoch, b"\x01example.org:443", stream=7))
    # OPENED is replayed on RESUME without another dial to the origin.
    ack, got, opened = offset, b"", False
    end = offset + len(message)
    for _ in range(32):
        kind, stream, pos, body = read_frame(epoch)
        if kind == PING and stream == 0 and not body:
            send(frame(PONG, epoch, pos=pos))
        elif kind == OPENED and (stream, pos, body) == (7, 0, b"") and not opened:
            opened = True
            send(frame(WINDOW, epoch, stream=7, pos=offset + 131072)
                 + frame(DATA, epoch, message, stream=7, pos=offset))
        elif kind == ACK and opened and stream == 7 and not body and ack <= pos <= end:
            ack = pos
        elif kind == DATA and opened and stream == 7 and pos == offset + len(got):
            got += body
        else:
            raise ValueError("unexpected echo frame")
        if ack == end and got == message:
            send(frame(ACK, epoch, stream=7, pos=end) + frame(0x80, epoch, b"extension")
                 + frame(PING, epoch, pos=end))
            if read_frame(epoch) != (PONG, 0, end, b""):
                raise ValueError("missing barrier after ACK")
            return
    raise ValueError("incomplete echo")


def exercise(device, attempt):
    first = open_device(device)
    send(request(attempt, session_key(attempt.public, first), first, 1))
    welcome(1)  # Simulate lost first WELCOME. No token or acknowledgement retained.
    second = open_device(device)
    key = session_key(attempt.public, second)
    send(request(attempt, key, second, 2, retry=True))
    token = welcome(2)
    echo(2, 0, b"one")
    third = open_device(device)
    if len({first, second, third}) != 3:
        raise ValueError("expected independent bindings")
    send(request(attempt, key, third, 5, issued=2, token=token))
    if welcome(5) == token:
        raise ValueError("unrotated token")
    echo(5, 3, b"two")
    send(frame(BYE, 5))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", default="openssl")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--live", action="store_true")
    action.add_argument("--print-vectors", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        device = SigningKey(args.openssl, folder, "device")
        attempt = SigningKey(args.openssl, folder, "attempt")
        corpus = vectors(device, attempt)
        if args.print_vectors:
            print(json.dumps(corpus, indent=2))
        else:
            runpy.run_path(str(CORPUS.with_name("v1_peer.py")))["check_vectors"]()
            if json.loads(CORPUS.read_text("ascii")) != corpus:
                raise ValueError("F1 wire vectors differ")
            if args.live:
                exercise(device, attempt)
            else:
                print(f"v1 and {len(corpus['wire'])} F1 frames plus device authentication OK")
