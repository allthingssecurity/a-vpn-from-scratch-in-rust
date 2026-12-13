#!/usr/bin/env python3
"""Chapter 4, "A fingerprint machine (BLAKE2s, and HMAC over it)": every
number the chapter works by hand, recomputed with nothing but Python's
standard library (Python 3.9 or newer). A second, independent calculator:
hashlib.blake2s and hmac are Python's own (written in C, from the BLAKE2
designers' code), and a few lines here redo BLAKE2s's first steps and
ChaCha20 from the RFCs' text. One line per worked step, in the chapter's
order, each labelled with its section. The "Your turn" answers print only
with --answers.

    python3 code/ch04-fingerprint/byhand.py [--answers]
"""
import hashlib
import hmac
import math
import struct
import sys

M32 = 0xFFFFFFFF


def show(section, text):
    print("%s %s" % (section, text))


def h8(x):
    return "0x%08X" % x


def register(lines, start=0):
    """Dadaji's toy register: each total is (last total × 31 + the line),
    keeping the last three digits (mod 1000)."""
    totals, t = [], start
    for amount in lines:
        t = (t * 31 + amount) % 1000
        totals.append(t)
    return totals


# --- BLAKE2s's pieces, from RFC 7693's text (for the hand steps) ---
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def G(v, a, b, c, d, x, y):
    v[a] = (v[a] + v[b] + x) & M32; v[d] = rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & M32;     v[b] = rotr(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + y) & M32; v[d] = rotr(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & M32;     v[b] = rotr(v[b] ^ v[c], 7)


def compress(h, block, t, last):
    m = list(struct.unpack("<16I", block))
    v = h[:] + IV[:]
    v[12] ^= t & M32
    v[13] ^= t >> 32
    if last:
        v[14] ^= M32
    for i in range(10):
        s = SIGMA[i]
        G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]); G(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
        G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]); G(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
        G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]); G(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
        G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]); G(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
    return [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]


# --- ChaCha20 (RFC 8439), only to show the first sealed bytes in 4.9 ---
def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 7)


def chacha_block(key, counter, nonce):
    st = (list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
          + [counter] + list(struct.unpack("<3I", nonce)))
    w = st[:]
    for _ in range(10):
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & M32 for a, b in zip(w, st)])


def H(key, msg):
    return hmac.new(key, msg, hashlib.blake2s).digest()


def kdf(key, data, n):
    t0 = H(key, data)
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = H(t0, prev + bytes([i]))
        out.append(prev)
    return t0, out


def nib(x):
    """A byte in bits, two groups of four: 0x33 -> '0011 0011'."""
    b = "{:08b}".format(x)
    return b[:4] + " " + b[4:]


def sp(b):
    return " ".join("%02x" % x for x in b)


SECRET = bytes.fromhex("1cddb9903bafa492fbc4a107e4888f1829d86f347126e516cd709afa70b87ee6")
SALTS = [("start 1", "a0c21c1e1270c59085be7151004da0d9"),
         ("start 2", "866c93ceea9675f54a8dbc855c9c2035")]


def main():
    # 4.1 the register, and a real print
    lines = [120, 45, 300]
    t = register(lines)
    show("§4.1", "register 120, 45, 300: totals %d, %d, %d" % tuple(t))
    show("§4.1", "line 1: 0 × 31 + 120 = 120")
    show("§4.1", "line 2: 120 × 31 + 45 = %d, last three digits %d" % (120 * 31 + 45, t[1]))
    show("§4.1", "line 3: %d × 31 + 300 = %d, last three digits %d" % (t[1], t[1] * 31 + 300, t[2]))
    t2 = register([121, 45, 300])
    show("§4.1", "register 121, 45, 300: totals %d, %d, %d" % tuple(t2))
    a = hashlib.blake2s(b"send revati-v3.pdf").digest()
    b = hashlib.blake2s(b"send revati-v1.pdf").digest()
    show("§4.1", "print of 'send revati-v3.pdf': " + a.hex())
    show("§4.1", "print of 'send revati-v1.pdf': " + b.hex())
    bits = sum(bin(x ^ y).count("1") for x, y in zip(a, b))
    show("§4.1", "bits that differ: %d of 256" % bits)
    show("§4.1", "'3' = 0x33 = %s, '1' = 0x31 = %s: 0x33 ^ 0x31 = 0x%02x, %d bit differs"
         % (nib(0x33), nib(0x31), 0x33 ^ 0x31, bin(0x33 ^ 0x31).count("1")))
    show("§4.1", "%d of 256 bits is about half (128)" % bits)

    # 4.2 the state's starting words and the parameter word
    show("§4.2", "state: 8 words × 4 bytes = %d bytes; block: 16 words × 4 = %d bytes" % (8 * 4, 16 * 4))
    show("§4.2", "parameter word, unkeyed, 32 out: 0x0101kknn = 0x01010020")
    pairs = [(0x6A, 0x01), (0x09, 0x01), (0xE6, 0x00), (0x67, 0x20)]
    show("§4.2", "byte by byte: " + ", ".join("%02X ^ %02X = %02X" % (a_, b_, a_ ^ b_) for a_, b_ in pairs))
    show("§4.2", "67 ^ 20: %s ^ %s = %s = 0x%02X" % (nib(0x67), nib(0x20), nib(0x67 ^ 0x20), 0x67 ^ 0x20))
    show("§4.2", "h[0] = 0x6A09E667 ^ 0x01010020 = %s" % h8(IV[0] ^ 0x01010020))
    show("§4.2", "a 16-byte print: parameter word 0x01010010 (16 = 0x%02x); h[0] = %s" % (16, h8(IV[0] ^ 0x01010010)))
    root2 = math.isqrt(2 << 64)  # floor(2^32 x sqrt(2))
    show("§4.2", "sqrt(2) = 1.41421356..., 0.41421356... × 2^32 = %d = %s" % (root2 - (1 << 32), h8(root2 - (1 << 32))))

    # 4.3 abc, by hand: the block, the counter, the flag, G's first line
    m0 = struct.unpack("<I", b"abc\x00")[0]
    show("§4.3", "'abc' = 61 62 63, lowest byte first: m[0] = %s" % h8(m0))
    show("§4.3", "the eight starting words: " + " ".join(h8(w) for w in IV))
    show("§4.3", "v[0] = h[0] = %s; v[4] = h[4] = the fifth starting word, %s" % (h8(IV[0] ^ 0x01010020), h8(IV[4])))
    show("§4.3", "v[12] = the fifth starting word ^ t = 0x510E527F ^ 3 = %s" % h8(IV[4] ^ 3))
    show("§4.3", "v[14] = the seventh starting word, 0x1F83D9AB, flipped = %s" % h8(IV[6] ^ M32))
    v0 = IV[0] ^ 0x01010020
    s = v0 + 0x510E527F + m0
    show("§4.3", "G's first line: v[0] = 0x6B08E647 + 0x510E527F + 0x00636261 = %s, fits in 32 bits: %s"
         % (h8(s), "yes" if s <= M32 else "no"))
    show("§4.3", "BLAKE2s('abc'): " + sp(hashlib.blake2s(b"abc").digest()))
    show("§4.3", "G calls: 10 rounds × 8 = %d per block" % (10 * 8))
    show("§4.3", "a 150-byte message: 64 + 64 + 22 = 150; the last block gets 64 - 22 = %d zeros; t = 64, 128, 150" % (64 - 22))

    def seq(n, seed):
        x, y, out = (0xDEAD4BAD * seed) & M32, 1, bytearray()
        for _ in range(n):
            tt = (x + y) & M32
            x, y = y, tt
            out.append(tt >> 24)
        return bytes(out)
    grand = hashlib.blake2s()
    count = 0
    for outlen in (16, 20, 28, 32):
        for inlen in (0, 3, 64, 65, 255, 1024):
            m = seq(inlen, inlen)
            grand.update(hashlib.blake2s(m, digest_size=outlen).digest())
            grand.update(hashlib.blake2s(m, digest_size=outlen, key=seq(outlen, outlen)).digest())
            count += 2
    show("§4.3", "RFC 7693's self-test: %d prints (4 sizes × 6 lengths × 2), grand hash %s" % (count, grand.hexdigest()))

    # 4.4 keyed
    show("§4.4", "parameter word, key 32, 16 out: 0x01012010; h[0] = %s" % h8(IV[0] ^ 0x01012010))
    ring = hashlib.blake2s(b"send revati-v3.pdf", key=b"dadaji's seal ring", digest_size=16).hexdigest()
    guess = hashlib.blake2s(b"send revati-v3.pdf", key=b"Manav's guess", digest_size=16).hexdigest()
    show("§4.4", "keyed with dadaji's ring, 16 bytes: " + ring)
    show("§4.4", "keyed with Manav's guess:          " + guess)

    # 4.5 Raghav's fix on the toy register, then on BLAKE2s
    secret_line = 417
    tag = register([secret_line, 120, 45])
    show("§4.5", "Raghav's toy tag: register 417 (secret), 120, 45: totals %d, %d, %d; tag %d" % (tuple(tag) + (tag[-1],)))
    show("§4.5", "417 × 31 + 120 = %d, so %d; %d × 31 + 45 = %d, so %d" % (417 * 31 + 120, tag[1], tag[1], tag[1] * 31 + 45, tag[2]))
    forged = register([999], start=tag[-1])[0]
    show("§4.5", "Manav adds 999 below the tag: %d × 31 + 999 = %d, last three digits %d" % (tag[-1], tag[-1] * 31 + 999, forged))
    honest = register([secret_line, 120, 45, 999])[-1]
    show("§4.5", "the clerk's own total of 417, 120, 45, 999: %d (the same)" % honest)
    msg = SECRET + b"send revati-v3.pdf"
    rtag = hashlib.blake2s(msg).digest()
    show("§4.5", "Raghav's tag, Hash(secret ‖ message): " + rtag.hex())
    show("§4.5", "secret 32 + message 18 = %d bytes: one block, %d zero bytes of padding" % (len(msg), 64 - len(msg)))
    extra = b" and the bank file"
    h = list(struct.unpack("<8I", rtag))
    blk = extra + bytes(64 - len(extra))
    f = struct.pack("<8I", *compress(h, blk, 64 + len(extra), True))
    real = hashlib.blake2s(msg + bytes(64 - len(msg)) + extra).digest()
    show("§4.5", "Manav carries on from the tag:        " + f.hex())
    show("§4.5", "the real print of the longer message: " + real.hex())

    # 4.6 HMAC by hand
    key = b"test-key"
    kb = key + bytes(64 - len(key))
    show("§4.6", "key 'test-key': %s + %d zero bytes" % (sp(key), 64 - len(key)))
    show("§4.6", "'t' = 0x74: 0x74 ^ 0x36 = 0x%02x, 0x74 ^ 0x5c = 0x%02x" % (0x74 ^ 0x36, 0x74 ^ 0x5c))
    show("§4.6", "in bits: %s ^ %s = %s" % (nib(0x74), nib(0x36), nib(0x74 ^ 0x36)))
    show("§4.6", "the zero bytes: 0x00 ^ 0x36 = 0x36, 0x00 ^ 0x5c = 0x5c")
    show("§4.6", "inner pass 64 + 10 = %d bytes; outer pass 64 + 32 = %d bytes" % (64 + 10, 64 + 32))
    show("§4.6", "XOR 0x36 (inside):  %s 36 36 ..." % sp(bytes(x ^ 0x36 for x in key)))
    show("§4.6", "XOR 0x5c (outside): %s 5c 5c ..." % sp(bytes(x ^ 0x5c for x in key)))
    inner = hashlib.blake2s(bytes(x ^ 0x36 for x in kb) + b"test-input").digest()
    show("§4.6", "inner print: " + inner.hex())
    outer = hashlib.blake2s(bytes(x ^ 0x5c for x in kb) + inner).digest()
    show("§4.6", "outer print = HMAC('test-key', 'test-input'): " + outer.hex())
    show("§4.6", "Python's hmac module agrees: %s" % (H(key, b"test-input") == outer))

    # 4.7 the KDF
    t0, (t1, t2, t3) = kdf(key, b"test-input", 3)
    show("§4.7", "τ0 = HMAC('test-key', 'test-input'): " + t0.hex())
    show("§4.7", "τ1 = HMAC(τ0, 01):      " + t1.hex())
    show("§4.7", "τ2 = HMAC(τ0, τ1 ‖ 02): " + t2.hex())
    show("§4.7", "τ3 = HMAC(τ0, τ2 ‖ 03): " + t3.hex())
    show("§4.7", "Kdf2: 3 HMACs × 2 BLAKE2s passes = %d passes" % (3 * 2))

    # 4.8 the trap
    w0 = hashlib.blake2s(b"test-input", key=key).digest()
    w1 = hashlib.blake2s(b"\x01", key=w0).digest()
    show("§4.8", "with keyed BLAKE2s, τ0: " + w0.hex())
    show("§4.8", "with keyed BLAKE2s, τ1: " + w1.hex())
    show("§4.8", "the same as the Go version's t0 (6f0e5ad3...)? %s" % ("yes" if w1 == t1 else "no"))
    show("§4.8", "first four bytes, HMAC against keyed: τ0 %s against %s; τ1 %s against %s"
         % (sp(t0[:4]), sp(w0[:4]), sp(t1[:4]), sp(w1[:4])))

    # 4.9 one secret, a salt per start
    show("§4.9", "card: salt 16 + counter 8 + ping 84 + tag 16 = %d bytes" % (16 + 8 + 84 + 16))
    show("§4.9", "on the cable: 20 + 8 + 124 = %d bytes, %d more than chapter 3's 136" % (20 + 8 + 124, 152 - 136))
    show("§4.9", "the TUN's limit: 1500 - 28 - 16 - 8 - 16 = %d" % (1500 - 28 - 16 - 8 - 16))
    show("§4.9", "a 1,432-byte ping on the cable: 28 + 16 + 8 + 1432 + 16 = %d" % (28 + 16 + 8 + 1432 + 16))
    for start, salt in SALTS:
        salt = bytes.fromhex(salt)
        _, (ira, raghav) = kdf(salt, SECRET, 2)
        show("§4.9", "%s: salt %s" % (start, salt.hex()))
        show("§4.9", "  Ira's key    " + ira.hex())
        show("§4.9", "  Raghav's key " + raghav.hex())
        ks = chacha_block(ira, 1, bytes(12))
        card = bytes(x ^ y for x, y in zip(b"send revati-v3.pdf", ks))
        show("§4.9", "  counter 0 sealed: " + sp(card))
    show("§4.9", "two random 16-byte salts alike: 1 in 2^128 = 1 in %d (%d digits)" % (1 << 128, len(str(1 << 128))))
    show("§4.9", "pairs among a billion starts: 10^9 × 10^9 / 2 = 10^18 / 2 = %d" % (10 ** 18 // 2))
    show("§4.9", "the same salt among a billion starts: about 10^18 / 2 / 2^128 = %.1e" % (1e18 / 2 / 2 ** 128))

    # 4.11 the first ping's hops, on the lab VM's one clock
    # (results/raw/ch04-hops.txt: microseconds after 1797145012 s)
    ira = {"tun_out": 10595, "eth_out": 10642, "eth_in": 10742, "tun_in": 10766}
    rag = {"eth_in": 10644, "tun_in": 10703, "tun_out": 10713, "eth_out": 10740}
    t0 = ira["tun_out"]

    def ms(us):
        return "%.3f ms" % ((us - t0) / 1000.0)
    show("§4.11", "Ira's cable: %s; Raghav's cable: %s; Raghav's TUN: %s" % (ms(ira["eth_out"]), ms(rag["eth_in"]), ms(rag["tun_in"])))
    show("§4.11", "reply in Raghav's TUN: %s, on his cable: %s; Ira's cable: %s; Ira's TUN: %s"
         % (ms(rag["tun_out"]), ms(rag["eth_out"]), ms(ira["eth_in"]), ms(ira["tun_in"])))
    steps = [ira["eth_out"] - ira["tun_out"], rag["tun_in"] - rag["eth_in"],
             rag["eth_out"] - rag["tun_out"], ira["tun_in"] - ira["eth_in"]]
    show("§4.11", "each piece: %d - %d, %d - %d, %d - %d, %d - %d (µs after 0)"
         % (ira["eth_out"] - t0, 0, rag["tun_in"] - t0, rag["eth_in"] - t0, rag["eth_out"] - t0, rag["tun_out"] - t0,
            ira["tun_in"] - t0, ira["eth_in"] - t0))
    show("§4.11", "pouch's four pieces of work: %d + %d + %d + %d = %d µs of %d"
         % (tuple(steps) + (sum(steps), ira["tun_in"] - t0)))
    show("§4.11", "Raghav's open, chapter 3: 22 µs; now %d µs, a new salt's Kdf2 included" % steps[1])
    show("§4.11", "Raghav's step against chapter 3's: %d - 22 = %d µs" % (steps[1], steps[1] - 22))

    # 4.12 the speed, counted (results/raw/ch04-speed.txt)
    show("§4.12", "one Kdf2 at 827,711 a second: 1 / 827,711 s = %.2f µs" % (1e6 / 827711))
    show("§4.12", "one HMAC at 2,497,926 a second: %.2f µs; Kdf2 is 3 HMACs, about %.2f µs" % (1e6 / 2497926, 3e6 / 2497926))

    if "--answers" in sys.argv:
        print("-- answers --")
        a1 = register([120, 46, 300])
        show("§4.14", "1. register 120, 46, 300: totals %d, %d, %d" % tuple(a1))
        show("§4.14", "2. key 16, 32 out: parameter word 0x01011020; h[0] = %s" % h8(IV[0] ^ 0x01011020))
        show("§4.14", "3. a 1,000-byte packet: 16 + 8 + 1000 + 16 = %d bytes, %d on the cable" % (1040, 1040 + 28))


if __name__ == "__main__":
    main()
