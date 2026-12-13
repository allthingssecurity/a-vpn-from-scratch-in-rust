#!/usr/bin/env python3
"""Chapter 5, "The handshake": every number the chapter works by hand,
recomputed with nothing but Python's standard library (Python 3.9 or
newer). A second, independent calculator: X25519 is redone here from RFC
7748's own pseudo-code with Python's whole numbers, ChaCha20-Poly1305 from
RFC 8439's text, and BLAKE2s and HMAC are Python's own hashlib and hmac.
So the whole handshake, both letters byte for byte, is computed twice, once
by pouch's Rust and once here. One line per worked step, in the chapter's
order, each labelled with its section. The "Your turn" answers print only
with --answers.

    python3 code/ch05-handshake/byhand.py [--answers]
"""
import base64
import hashlib
import hmac
import struct
import sys


def show(section, text):
    print("%s %s" % (section, text))


# --- §5.2: the small clock -------------------------------------------------

def powers(g, n, p):
    """g, g^2, ..., g^n on a clock of p hours, one multiplication a step."""
    out, x = [], 1
    for _ in range(n):
        x = x * g % p
        out.append(x)
    return out


# --- X25519, from RFC 7748 section 5 (Python's numbers have no size limit) --

P = 2 ** 255 - 19
A24 = 121665


def clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519(k, u):
    k = int.from_bytes(clamp(k), "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = bytes([9]) + bytes(31)


def public(k):
    return x25519(k, BASE)


# --- ChaCha20-Poly1305, from RFC 8439 sections 2.1 to 2.8 ------------------

M32 = 0xFFFFFFFF


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def chacha_block(key, counter, nonce):
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + [counter]
    s += list(struct.unpack("<3I", nonce))
    w = s[:]

    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & M32; w[d] = rotl(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & M32; w[b] = rotl(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & M32; w[d] = rotl(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & M32; w[b] = rotl(w[b] ^ w[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + s[i]) & M32 for i in range(16)])


def chacha_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha_block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], ks))
    return bytes(out)


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc, p = 0, (1 << 130) - 5
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def pad16(b):
    return b + bytes(-len(b) % 16)


def nonce_of(counter):
    return bytes(4) + struct.pack("<Q", counter)


def aead_seal(key, counter, plain, ad):
    n = nonce_of(counter)
    otk = chacha_block(key, 0, n)[:32]
    ct = chacha_xor(key, 1, n, plain)
    mac = pad16(ad) + pad16(ct) + struct.pack("<QQ", len(ad), len(ct))
    return ct + poly1305(otk, mac)


# --- BLAKE2s, HMAC and the KDF: Python's own (chapter 4) --------------------

def hash_(b):
    return hashlib.blake2s(b).digest()


def hmac_(k, m):
    return hmac.new(k, m, hashlib.blake2s).digest()


def kdf(n, key, data):
    t0 = hmac_(key, data)
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac_(t0, prev + bytes([i]))
        out.append(prev)
    return out


def mac16(key, data):
    return hashlib.blake2s(data, key=key, digest_size=16).digest()


# --- the Noise IKpsk2 handshake, as the whitepaper writes it (5.4.2-5.4.5) --

CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"


def handshake(prologue, si, sr, ei, er, payload1, payload2, q, steps=None):
    """Both letters' Noise parts and the end state, from the initiator's
    side. Returns (letter 1 body, letter 2 body, ck, h)."""
    si_pub, sr_pub, ei_pub, er_pub = public(si), public(sr), public(ei), public(er)

    def note(what):
        if steps is not None:
            steps.append((what, ck, h))
    ck = hash_(CONSTRUCTION); h = ck; note("start: Hash(construction)")
    h = hash_(h + prologue); note("prologue")
    h = hash_(h + sr_pub); note("responder's static public key")
    ck = kdf(1, ck, ei_pub)[0]; h = hash_(h + ei_pub); note("e")
    ck, k = kdf(2, ck, x25519(ei, sr_pub)); note("es")
    s_enc = aead_seal(k, 0, si_pub, h); h = hash_(h + s_enc); note("s")
    ck, k = kdf(2, ck, x25519(si, sr_pub)); note("ss")
    p_enc = aead_seal(k, 0, payload1, h); h = hash_(h + p_enc); note("payload")
    body1 = ei_pub + s_enc + p_enc
    ck = kdf(1, ck, er_pub)[0]; h = hash_(h + er_pub); note("e (Raghav)")
    ck = kdf(1, ck, x25519(ei, er_pub))[0]; note("ee")
    ck = kdf(1, ck, x25519(si, er_pub))[0]; note("se")
    ck, t, k = kdf(3, ck, q); h = hash_(h + t); note("slot")
    e_enc = aead_seal(k, 0, payload2, h); h = hash_(h + e_enc); note("payload (Raghav)")
    body2 = er_pub + e_enc
    return body1, body2, ck, h


# --- pouch's test keys and seeded source (pouch/src/keys.rs) ----------------

SEED = 20261213
NOW = 1797120000


def test_key(name):
    return clamp(hash_(("pouch test key %s %d" % (name, SEED)).encode()))


class Seeded:
    """splitmix64, as pouch's Random::Seeded."""
    def __init__(self, s):
        self.s = s

    def next(self):
        m = (1 << 64) - 1
        self.s = (self.s + 0x9E3779B97F4A7C15) & m
        z = self.s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & m
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & m
        return z ^ (z >> 31)

    def index(self):
        return self.next() & M32

    def key(self):
        return clamp(b"".join(struct.pack("<Q", self.next()) for _ in range(4)))


def b64(k):
    return base64.b64encode(k).decode()


def main():
    answers = "--answers" in sys.argv

    # §5.2 the clock of 17 hours, g = 3
    g, p = 3, 17
    pw = powers(g, 16, p)
    show("§5.2", "powers of 3 on a 17-hour clock, 3^1 to 3^16: %s" % ", ".join(map(str, pw)))
    a, b = 6, 11
    show("§5.2", "Ira's secret a = %d: 3^%d = %s, so A = %d" % (a, a, " -> ".join(map(str, powers(g, a, p))), pw[a - 1]))
    show("§5.2", "Raghav's secret b = %d: 3^%d = %s, so B = %d" % (b, b, " -> ".join(map(str, powers(g, b, p))), pw[b - 1]))
    A, B = pw[a - 1], pw[b - 1]
    steps = powers(B, a, p)
    show("§5.2", "Ira: B^a = %d^%d = %s" % (B, a, " -> ".join(map(str, steps))))
    show("§5.2", "  the first step by hand: 7 × 7 = 49 = 2 × 17 + 15, so 15")
    steps_r = powers(A, b, p)
    show("§5.2", "Raghav: A^b = %d^%d = %s" % (A, b, " -> ".join(map(str, steps_r))))
    show("§5.2", "the same: %d = %d; and 3^(6 × 11) = 3^66, 66 = 4 × 16 + 2, 3^2 = %d" % (
        steps[-1], steps_r[-1], pow(3, 66, 17)))
    show("§5.2", "Ekta's search: which power of 3 is 15? 3^%d (at most 16 tries)" % (pw.index(15) + 1))

    # §5.3 X25519 at full size
    show("§5.3", "the clock: 2^255 - 19 = %d (%d digits)" % (P, len(str(P))))
    ka = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    kb = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    show("§5.3", "Alice's public key: %s" % public(ka).hex())
    show("§5.3", "Bob's public key:   %s" % public(kb).hex())
    show("§5.3", "Alice's secret:     %s" % x25519(ka, public(kb)).hex())
    show("§5.3", "Bob's secret:       %s" % x25519(kb, public(ka)).hex())
    c = clamp(ka)
    show("§5.3", "clamping: 0x%02x & 248 = 0x%02x; 0x%02x & 127 | 64 = 0x%02x" % (ka[0], c[0], ka[31], c[31]))
    show("§5.3", "the ladder: 255 steps, one for each bit from 254 down to 0")
    show("§5.3", "11 in binary: %s; from the top bit: 1, then 1 × 2 = 2, then 2 × 2 + 1 = 5, then 5 × 2 + 1 = %d" % (bin(11)[2:], 5 * 2 + 1))

    # §5.3 keys as text (base64)
    si, sr = test_key("ira"), test_key("raghav")
    show("§5.3", "32 bytes in base64: 32 = 10 × 3 + 2, so 10 × 4 + 4 = 44 characters, the last one '='")
    show("§5.3", "Ira's private key (TEST):    %s" % b64(si))
    show("§5.3", "Ira's public key:            %s" % b64(public(si)))
    show("§5.3", "Raghav's private key (TEST): %s" % b64(sr))
    show("§5.3", "Raghav's public key:         %s" % b64(public(sr)))

    # §5.6 the chain, with the book's seeded ephemerals
    ri, rr = Seeded(SEED), Seeded(SEED + 1)
    idx_i, ei = ri.index(), ri.key()
    idx_r, er = rr.index(), rr.key()
    show("§5.6", "Ira's ephemeral public key:    %s" % public(ei).hex())
    show("§5.6", "Raghav's ephemeral public key: %s" % public(er).hex())
    clock = struct.pack(">QI", 0x400000000000000A + NOW, 0)
    steps = []
    body1, body2, ck, h = handshake(IDENTIFIER, si, sr, ei, er, clock, b"", bytes(32), steps)
    show("§5.6", "Hash(construction) in full: %s" % steps[0][1].hex())
    for what, ck_, h_ in steps:
        show("§5.6", "%-32s ck %s  h %s" % (what, ck_[:4].hex(), h_[:4].hex()))

    # §5.7 the published Noise vector, recomputed here too
    v1, v2, _, vh = handshake(
        bytes.fromhex("4a6f686e2047616c74"),
        bytes.fromhex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"),
        bytes.fromhex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"),
        bytes.fromhex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a"),
        bytes.fromhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b"),
        bytes.fromhex("4c756477696720766f6e204d69736573"),
        bytes.fromhex("4d757272617920526f746862617264"),
        bytes.fromhex("54686973206973206d7920417573747269616e20706572737065637469766521"))
    show("§5.7", "cacophony letter 1: %d bytes = 32 + 48 + 16 + 16, starts %s" % (len(v1), v1[:8].hex()))
    show("§5.7", "cacophony letter 2: %d bytes = 32 + 15 + 16, starts %s" % (len(v2), v2[:8].hex()))
    show("§5.7", "cacophony handshake hash: %s" % vh.hex())

    # §5.8 letter 1, in the chapter's order: the fields, the sizes, the
    # sender index, the clock, the nonce, mac1's key
    m1 = bytes([1, 0, 0, 0]) + struct.pack("<I", idx_i) + body1
    key1 = hash_(b"mac1----" + public(sr))
    m1 += mac16(key1, m1) + bytes(16)
    for name, at, n in [("type", 0, 1), ("reserved", 1, 3), ("sender index", 4, 4), ("ephemeral", 8, 32),
                        ("static, sealed", 40, 48), ("timestamp, sealed", 88, 28), ("mac1", 116, 16),
                        ("mac2", 132, 16)]:
        show("§5.8", "  %3d %s (%d): %s" % (at, name, n, m1[at:at + n].hex()))
    show("§5.8", "sealed static: 32 + 16 = 48; sealed clock: 12 + 16 = 28")
    show("§5.8", "148 = 1 + 3 + 4 + 32 + 48 + 28 + 16 + 16 = %d" % (1 + 3 + 4 + 32 + 48 + 28 + 16 + 16))
    show("§5.8", "the sender index %d = 0x%08x, written lowest byte first: %s" % (idx_i, idx_i, struct.pack("<I", idx_i).hex()))
    show("§5.8", "the clock: 2^62 + 10 + %d = 0x%016x; nanoseconds 0 -> %s" % (NOW, 0x400000000000000A + NOW, clock.hex()))
    show("§5.8", "the nonce for both seals: counter 0, so 12 zero bytes: %s" % nonce_of(0).hex())
    show("§5.8", "mac1's key, Hash(\"mac1----\" ‖ Raghav's public key): %s" % key1.hex())
    show("§5.8", "letter 1 on the wire: 20 + 8 + 148 = %d bytes" % (20 + 8 + len(m1)))

    # §5.9 letter 2 and the two keys
    m2 = bytes([2, 0, 0, 0]) + struct.pack("<II", idx_r, idx_i) + body2
    m2 += mac16(hash_(b"mac1----" + public(si)), m2) + bytes(16)
    for name, at, n in [("type", 0, 1), ("reserved", 1, 3), ("sender index", 4, 4), ("receiver index", 8, 4),
                        ("ephemeral", 12, 32), ("empty, sealed", 44, 16), ("mac1", 60, 16), ("mac2", 76, 16)]:
        show("§5.9", "  %3d %s (%d): %s" % (at, name, n, m2[at:at + n].hex()))
    show("§5.9", "92 = 1 + 3 + 4 + 4 + 32 + 16 + 16 + 16 = %d" % (1 + 3 + 4 + 4 + 32 + 16 + 16 + 16))
    t_send, t_recv = kdf(2, ck, b"")
    show("§5.9", "Kdf2(ck, nothing): Ira's send key       %s" % t_send.hex())
    show("§5.9", "Kdf2(ck, nothing): Ira's receive key    %s" % t_recv.hex())
    show("§5.9", "letter 2 on the wire: 20 + 8 + 92 = %d bytes" % (20 + 8 + len(m2)))
    show("§5.9", "both letters: 148 + 92 = %d bytes; on the wire 176 + 120 = %d" % (148 + 92, 176 + 120))

    # §5.10 Ekta's capture
    show("§5.10", "the port in hex: 0xca6c = 12 × 4,096 + 10 × 256 + 6 × 16 + 12 = %d" % (12 * 4096 + 10 * 256 + 6 * 16 + 12))
    show("§5.10", "letter 1 starts at byte 20 + 8 = 28 of the capture")

    # §5.11 first light hop by hop (results/raw/ch05-first-light.txt and
    # ch05-hops.txt): pouch's own 123 µs to the send, then tcpdump's clock
    # on the two cables, counted from Ira's cable (.511854)
    sent, done = 123, 473
    ira_out, r_in, r_out, ira_in = 511854, 511856, 512097, 512100
    show("§5.11", "Ira's cable: letter 1 out at %.3f ms (pouch's own measure)" % (sent / 1000))
    show("§5.11", "Raghav's cable: %.3f + 0.%03d = %.3f ms" % (sent / 1000, r_in - ira_out, (sent + r_in - ira_out) / 1000))
    show("§5.11", "Raghav's cable, letter 2 out: %.3f + 0.%03d = %.3f ms" % (sent / 1000, r_out - ira_out, (sent + r_out - ira_out) / 1000))
    show("§5.11", "the kernel's work: %d - %d = %d µs" % (r_out, r_in, r_out - r_in))
    show("§5.11", "Ira's cable, letter 2 in: %.3f + 0.%03d = %.3f ms" % (sent / 1000, ira_in - ira_out, (sent + ira_in - ira_out) / 1000))
    show("§5.11", "Ira's pouch, two keys: %.3f ms; after letter 2 arrived: %d - %d = %d µs" % (
        done / 1000, done, sent + ira_in - ira_out, done - (sent + ira_in - ira_out)))

    # §5.12 the other way round: what the kernel sent after the handshake
    show("§5.12", "the kernel sent 148 + 128 = %d bytes, received 92" % (148 + 128))
    show("§5.12", "on the wire: 176, 120, then 20 + 8 + 128 = %d bytes" % (20 + 8 + 128))

    # §5.15 counting the work, and the wire at 10 Mbit/s
    show("§5.15", "X25519 per side: Ira 1 (her ephemeral's public key) + 4 (es, ss, ee, se) = 5; Raghav 1 + 4 = 5")
    show("§5.15", "on the Mac: 10 × 35 = %d µs of the 378 for one whole handshake" % (10 * 35))
    show("§5.15", "both letters at 10 Mbit/s: (176 + 120) × 8 / 10,000,000 s = %.4f ms" % ((176 + 120) * 8 / 10e6 * 1e3))

    if answers:
        print("-- answers --")
        a2, b2 = 3, 5
        A2, B2 = pow(3, a2, 17), pow(3, b2, 17)
        show("§5.17", "1. A = 3^3 = %d, B = 3^5 = %d; Ira: %d^3 = %s; Raghav: %d^5 = %s" % (
            A2, B2, B2, " -> ".join(map(str, powers(B2, a2, 17))), A2, " -> ".join(map(str, powers(A2, b2, 17)))))
        show("§5.17", "2. a 200-byte payload in letter 1: 148 - 28 + (200 + 16) = %d bytes" % (148 - 28 + 200 + 16))
        show("§5.17", "3. a clock reading of 2026-12-13 00:00:01: %s" % struct.pack(">QI", 0x400000000000000A + NOW + 1, 0).hex())


if __name__ == "__main__":
    main()
