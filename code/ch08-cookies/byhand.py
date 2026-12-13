#!/usr/bin/env python3
"""Chapter 8, by hand then by python3: every number the chapter works out,
in the order the chapter shows them, each line labelled with its section.
A second, independent calculator: BLAKE2s comes from Python's hashlib, and
ChaCha20, HChaCha20 and Poly1305 are written again below from the RFC and
the draft, so a bug in pouch's Rust cannot both make a number and confirm
it. Python 3.9 or newer, standard library only.
    python3 code/ch08-cookies/byhand.py [--answers]
"""
import hashlib
import sys

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1


def splitmix(state):
    """pouch's seeded source (keys.rs): returns (new state, next value)."""
    state = (state + 0x9E3779B97F4A7C15) & M64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
    return state, z ^ (z >> 31)


def seeded_key(state):
    out = b""
    for _ in range(4):
        state, v = splitmix(state)
        out += v.to_bytes(8, "little")
    k = bytearray(out)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return state, bytes(k)


def seeded_fill(state, n):
    out = b""
    while len(out) < n:
        state, v = splitmix(state)
        out += v.to_bytes(8, "little")[: n - len(out)]
    return state, out


def mac(key, data):
    """The protocol's Mac: keyed BLAKE2s, 16 bytes out."""
    return hashlib.blake2s(data, key=key, digest_size=16).digest()


def rotl(x, n):
    return ((x << n) & M32) | (x >> (32 - n))


def quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32
    s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32
    s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = rotl(s[b] ^ s[c], 7)


def words(b):
    return [int.from_bytes(b[i:i + 4], "little") for i in range(0, len(b), 4)]


def start(key, row4):
    """'expand 32-byte k', the key, then the last row (16 bytes)."""
    return [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + words(key) + words(row4)


def rounds(s):
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            quarter(s, a, b, c, d)


def hchacha20(key, nonce16):
    s = start(key, nonce16)
    rounds(s)
    return b"".join(w.to_bytes(4, "little") for w in s[:4] + s[12:])


def chacha_block(key, counter, nonce12):
    s0 = start(key, counter.to_bytes(4, "little") + nonce12)
    s = list(s0)
    rounds(s)
    return b"".join(((x + y) & M32).to_bytes(4, "little") for x, y in zip(s, s0))


def poly1305(otk, msg):
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16] + b"\x01"
        acc = (acc + int.from_bytes(block, "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def aead_seal(key, nonce12, aad, plain):
    """RFC 8439, 2.8: ChaCha20 from block 1, Poly1305 keyed by block 0."""
    stream = b"".join(chacha_block(key, 1 + i, nonce12) for i in range((len(plain) + 63) // 64))
    ct = bytes(a ^ b for a, b in zip(plain, stream))
    pad = lambda n: b"\x00" * ((16 - n % 16) % 16)
    m = aad + pad(len(aad)) + ct + pad(len(ct))
    m += len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little")
    return ct + poly1305(chacha_block(key, 0, nonce12)[:32], m)


def b64(text):
    import base64
    return base64.b64decode(text)


def say(line):
    print(line)


RAGHAV_PUB = b64("2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=")
# Ira's first letter 1 (chapter 5's handshake, which this script does not
# redo): its sender index and its mac1, as pouch writes them with the
# book's seed. Every byte below is worked from these two and the seed.
SENDER = 0xB8C33AFD
MAC1 = bytes.fromhex("c3864181dd058d6e26e64bad5122417b")

# §8.1 the flood and what it costs
say("§8 opening: 439257 refusals over the flood's 20 s: 439257 / 20 = %d a second" % (439257 // 20))
say("§8.1 one stranger without cookies on the Mac (chapter 7): 29.3 µs, so 1,000,000 / 29.3 = %d a second" % (1000000 // 29.3))
say("§8.1 100000 letters 1 a second, 176 bytes on the wire each: %d bytes a second" % (100000 * 176))
say("§8.1 pouch without cookies read about 22300 of 100000 a second: %d a second never reach it" % (100000 - 22300))

# §8.2 the cookie
st, v = splitmix(20261213)
say("§8.2 Ira's letter 1: sender index %#010x" % (v & M32))
say("§8.2 its mac1: %s" % MAC1.hex())
rs, secret = seeded_key(20261214)
say("§8.2 the secret: %s" % secret.hex())
say("§8.2 by pencil: 192 = 12 × 16 + 0 = %d, so c0" % (12 * 16 + 0))
say("§8.2 by pencil: 51820 = 202 × 256 + 108 = %d" % (202 * 256 + 108))
say("§8.2 by pencil: 202 = 12 × 16 + 10 = %d, so ca; 108 = 6 × 16 + 12 = %d, so 6c" % (12 * 16 + 10, 6 * 16 + 12))
say("§8.2 by pencil: 40000 = 156 × 256 + 64, and 156 = 9c, 64 = 40")
for ip, port in (("192.0.2.1", 51820), ("192.0.2.1", 40000), ("192.0.2.3", 51820)):
    a = bytes(int(x) for x in ip.split(".")) + port.to_bytes(2, "big")
    say("§8.2 %s:%d: %s -> cookie %s" % (ip, port, a.hex(), mac(secret, a).hex()))
cookie = mac(secret, bytes([192, 0, 2, 1]) + (51820).to_bytes(2, "big"))

# §8.3 the reply
key = hashlib.blake2s(b"cookie--" + RAGHAV_PUB, digest_size=32).digest()
say("§8.3 the cookie key, Hash(\"cookie--\" ‖ Raghav's public key): %s" % key.hex())
rs, nonce = seeded_fill(rs, 24)
say("§8.3 the nonce: %s" % nonce.hex())
sub = hchacha20(key, nonce[:16])
n12 = b"\x00" * 4 + nonce[16:]
say("§8.4 HChaCha20(key, nonce bytes 0-15): %s" % sub.hex())
say("§8.4 ChaCha20's 12-byte nonce: %s" % n12.hex())
sealed = aead_seal(sub, n12, MAC1, cookie)
say("§8.3 the cookie, sealed: %s" % sealed.hex())
reply = bytes([3, 0, 0, 0]) + SENDER.to_bytes(4, "little") + nonce + sealed
for i in range(4):
    say("§8.3 the reply, bytes %2d-%2d: %s" % (16 * i, 16 * i + 15, reply[16 * i:16 * i + 16].hex()))
say("§8.4 draft 2.2.1: HChaCha20(00..1f, 000000090000004a0000000031415927) = %s"
    % hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")).hex())
say("§8.3 a cookie reply: 1 + 3 + 4 + 24 + 32 = %d bytes" % (1 + 3 + 4 + 24 + 32))
say("§8.3 the sealed cookie: 16 + 16 = %d bytes" % (16 + 16))
say("§8.3 on the wire: 64 + 28 = %d bytes back for 148 + 28 = %d bytes in: %.2f of it" % (64 + 28, 148 + 28, 92 / 176))

# §8.4 random nonces: the token board, then the real sizes
def repeat_chance(n, k):
    p = 1.0
    for i in range(k):
        p *= (n - i) / n
    return 1 - p

for draws in (2, 5, 12, 20):
    say("§8.4 tokens 00 to 99, %d draws: %d × %d / 2 = %d pairs; a repeat %.1f%%"
        % (draws, draws, draws - 1, draws * (draws - 1) // 2, 100 * repeat_chance(100, draws)))
say("§8.4 5 draws: 10 pairs × 1 in 100 = about %d in 100" % (10 * 1))
year = 100000 * 365 * 24 * 3600
pairs = year * (year - 1) // 2
say("§8.4 a year of cookie replies at 100000 a second: %d nonces" % year)
say("§8.4 their pairs: %s, a %d-digit number" % ("{:,}".format(pairs), len(str(pairs))))
say("§8.4 12 random bytes: 2^96 = %d, a %d-digit number" % (2 ** 96, len(str(2 ** 96))))
say("§8.4 pairs / values: about %.1f × 10^24 / about %.1f × 10^28 = %.7f, a repeat about 1 time in %d"
    % (pairs / 1e24, 2 ** 96 / 1e28, pairs / 2 ** 96, round(2 ** 96 / pairs)))
say("§8.4 24 random bytes: 2^192, a %d-digit number; values / pairs = a %d-digit number"
    % (len(str(2 ** 192)), len(str(2 ** 192 // pairs))))
say("§8.4 (curious) n × n / 2^97 = 1 in %d; n × n / 2^193 = 1 in 2^%.0f"
    % (round(2 ** 97 / year ** 2), 193 - 2 * __import__("math").log2(year)))

# §8.5 mac2 and the cookie's life
say("§8.5 Ira's retry: 5000 ms + 23 ms of jitter = %d ms after try 1" % (5000 + 23))
say("§8.5 a cookie is used for 120 - 5 = %d s (the kernel's COOKIE_SECRET_MAX_AGE - COOKIE_SECRET_LATENCY)" % (120 - 5))

# §8.6 under load
say("§8.6 the kernel: under load at 4096 / 8 = %d letters waiting" % (4096 // 8))
say("§8.6 wireguard-go: under load at 1024 / 8 = %d letters waiting" % (1024 // 8))
say("§8.6 the jar per address: one token every 1000 ms / 20 = %d ms, at most 5 at once" % (1000 // 20))

# §8.7 and §8.8 Ira's pings: those sent before letter 2 had no keys
say("§8.7 pouch under the flood: 16 pings, 9 before letter 2, 16 - 9 = %d after, all answered" % (16 - 9))
say("§8.8 the kernel under the flood: 16 pings, 4 before letter 2, 16 - 4 = %d after, all answered" % (16 - 4))

# §8.10 the limit per address, against a flood with Ira's address on it
say("§8.10 20 tokens a second for 100787 letters from 192.0.2.1: 1 chance in %d for Ira's letter 1" % round(100787 / 20))

# §8.11 the wall: Ira's train
say("§8.11 pouch as Raghav: no answer from 10.6 s to 25.2 s: %.1f s" % (25.2 - 10.6))

if "--answers" in sys.argv:
    print("-- answers --")
    a = bytes([192, 0, 2, 3]) + (7702).to_bytes(2, "big")
    say("1. 192.0.2.3:7702: 7702 = 30 × 256 + 22 = 1e 16, so %s" % a.hex())
    say("2. 50000 letters 1 a second: %d bytes a second in, %d bytes of cookie replies out" % (50000 * 176, 50000 * 92))
    say("3. 365 birthdays: a repeat after 23 people %.1f%%" % (100 * repeat_chance(365, 23)))
