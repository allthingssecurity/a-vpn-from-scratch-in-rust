#!/usr/bin/env python3
"""Chapter 3, "Sealing the pouch (ChaCha20-Poly1305)": every number the
chapter works by hand, recomputed with nothing but Python's standard
library (Python 3.9 or newer). A second, independent calculator: its own
ChaCha20 and Poly1305, a few lines each, written from RFC 8439's text.
One line per worked step, in the chapter's order, each labelled with its
section. The "Your turn" answers print only with --answers.

    python3 ch03-seal/byhand.py [--answers]      (from the code folder)
"""
import struct
import sys

M32 = 0xFFFFFFFF


def show(section, text):
    print(f"{section} {text}")


def b4(x):
    return format(x, "04b")


def b8(x):
    return format(x, "08b")


def b8s(x):
    return format(x, "08b")[:4] + " " + format(x, "08b")[4:]


def rotl(x, n, bits=32):
    m = (1 << bits) - 1
    return ((x << n) | (x >> (bits - n))) & m


def qr(s, a, b, c, d, rolls=(16, 12, 8, 7), bits=32):
    m = (1 << bits) - 1
    s[a] = (s[a] + s[b]) & m; s[d] = rotl(s[d] ^ s[a], rolls[0], bits)
    s[c] = (s[c] + s[d]) & m; s[b] = rotl(s[b] ^ s[c], rolls[1], bits)
    s[a] = (s[a] + s[b]) & m; s[d] = rotl(s[d] ^ s[a], rolls[2], bits)
    s[c] = (s[c] + s[d]) & m; s[b] = rotl(s[b] ^ s[c], rolls[3], bits)


def chacha_state(key, counter, nonce):
    return (list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
            + [counter] + list(struct.unpack("<3I", nonce)))


def rounds(st):
    w = st[:]
    for _ in range(10):
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
    return w


def block(key, counter, nonce):
    st = chacha_state(key, counter, nonce)
    return struct.pack("<16I", *[(a + b) & M32 for a, b in zip(rounds(st), st)])


def chacha(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], ks))
    return bytes(out)


P = (1 << 130) - 5
CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def poly_steps(key, msg):
    r = int.from_bytes(key[:16], "little") & CLAMP
    s = int.from_bytes(key[16:], "little")
    acc, steps = 0, []
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % P
        steps.append((n, acc))
    return r, s, steps, ((acc + s) % (1 << 128)).to_bytes(16, "little")


def pad16(x):
    return b"\0" * (-len(x) % 16)


def hx(b):
    return " ".join(f"{x:02x}" for x in b)


answers = "--answers" in sys.argv[1:]

# §3.2 hiding with XOR, on 4 bits
m, k = 0b0110, 0b1011
c = m ^ k
show("§3.2", f"message {b4(m)} XOR keystream {b4(k)} = {b4(c)} (sealed)")
show("§3.2", f"sealed {b4(c)} XOR keystream {b4(k)} = {b4(c ^ k)} (the message again)")
c2 = c ^ 0b0001
show("§3.2", f"Manav flips the last bit: {b4(c)} -> {b4(c2)}; Raghav gets {b4(c2)} XOR {b4(k)} = {b4(c2 ^ k)}, "
             f"the message with its last bit flipped")
show("§3.2", f"byte 13 of 'send revati-v3.pdf', counting from 0, is '{'send revati-v3.pdf'[13]}'")
show("§3.2", f"'3' XOR '1' = 0x{ord('3'):02x} XOR 0x{ord('1'):02x} = {b8(ord('3'))[:4]} {b8(ord('3'))[4:]} XOR "
             f"{b8(ord('1'))[:4]} {b8(ord('1'))[4:]} = {b8(ord('3') ^ ord('1'))[:4]} {b8(ord('3') ^ ord('1'))[4:]} "
             f"= 0x{ord('3') ^ ord('1'):02x}")

# §3.3 Raghav's fixed nonce: two messages, one keystream
m1, m2 = 0b0110, 0b0011
c1, c2 = m1 ^ k, m2 ^ k
show("§3.3", f"card 1 {b4(m1)} XOR {b4(k)} = {b4(c1)}; card 2 {b4(m2)} XOR {b4(k)} = {b4(c2)}")
show("§3.3", f"Ekta: {b4(c1)} XOR {b4(c2)} = {b4(c1 ^ c2)} = {b4(m1)} XOR {b4(m2)}: the keystream is gone")
show("§3.3", f"Ekta guesses card 1 = {b4(m1)}: {b4(c1 ^ c2)} XOR {b4(m1)} = {b4(c1 ^ c2 ^ m1)} = card 2")
show("§3.3", f"real bytes: 'm' XOR 's' = 0x{ord('m'):02x} XOR 0x{ord('s'):02x} = 0x{ord('m') ^ ord('s'):02x}")
show("§3.3", f"a 64-bit counter: 2^64 = {2 ** 64:,} nonces")
years = 2 ** 64 / 1_000_000 / (365 * 24 * 3600)
show("§3.3", f"a year: 365 × 24 × 3,600 = {365 * 24 * 3600:,} seconds")
show("§3.3", f"at a million cards a second: 2^64 / 1,000,000 / {365 * 24 * 3600:,} = {years:,.0f} years")

# §3.4 the quarter round: a toy on bytes, then the real one
show("§3.4", f"add on a clock of 256: 250 + 10 = {250 + 10}, round the clock {(250 + 10) % 256}")
r4 = b8(rotl(0b10010110, 4, 8))
show("§3.4", f"roll 1001 0110 left by 4 (byte toy): {r4[:4]} {r4[4:]}")
ta, tb, tc, td = 1, 2, 3, 4
s = [ta, tb, tc, td]
a = (s[0] + s[1]) & 0xFF
d1 = s[3] ^ a
d = rotl(d1, 4, 8)
show("§3.4", f"toy line 1: a = {ta} + {tb} = {a} ({b8s(a)}); d = {b8s(td)} XOR {b8s(a)} = {b8s(d1)}; "
             f"roll 4: {b8s(d)} = {d}")
cc = (s[2] + d) & 0xFF
b1 = s[1] ^ cc
bb = rotl(b1, 3, 8)
show("§3.4", f"toy line 2: c = {tc} + {d} = {cc} ({b8s(cc)}); b = {b8s(tb)} XOR {b8s(cc)} = {b8s(b1)}; "
             f"roll 3: {b8s(bb)} = {bb}")
a3 = (a + bb) & 0xFF
d3 = d ^ a3
dd = rotl(d3, 2, 8)
show("§3.4", f"toy line 3: a = {a} + {bb} = {a3} ({b8s(a3)}); d = {b8s(d)} XOR {b8s(a3)} = {b8s(d3)}; "
             f"roll 2: {b8s(dd)} = {dd}")
c4 = cc + dd
b4_ = bb ^ (c4 & 0xFF)
b4r = rotl(b4_, 1, 8)
show("§3.4", f"toy line 4: c = {cc} + {dd} = {c4}, round the clock {c4 % 256} ({b8s(c4 % 256)}); "
             f"b = {b8s(bb)} XOR {b8s(c4 % 256)} = {b8s(b4_)}; roll 1: {b8s(b4r)} = {b4r}")
toy = [ta, tb, tc, td]
qr(toy, 0, 1, 2, 3, rolls=(4, 3, 2, 1), bits=8)
show("§3.4", f"toy quarter round on a={ta} b={tb} c={tc} d={td}: a={toy[0]} b={toy[1]} c={toy[2]} d={toy[3]}")
toy5 = [1, 2, 3, 5]
qr(toy5, 0, 1, 2, 3, rolls=(4, 3, 2, 1), bits=8)
show("§3.4", f"one bit changed, d = 5 ({b8(5)}, was {b8(4)}): a={toy5[0]} b={toy5[1]} c={toy5[2]} d={toy5[3]}: "
             f"all four changed")
real = [1, 2, 3, 4]
ra = (1 + 2) & M32
rd = rotl(4 ^ ra, 16)
show("§3.4", f"real line 1 on 1, 2, 3, 4: a = 3, d = (4 XOR 3) roll 16 = 7 roll 16 = 0x{rd:08x} = {rd:,}")
s = [0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567]
qr(s, 0, 1, 2, 3)
show("§3.4", "RFC 8439 2.1.1: a=0x11111111 b=0x01020304 c=0x9b8d6f43 d=0x01234567 -> "
             + " ".join(f"{n}=0x{v:08x}" for n, v in zip("abcd", s)))

# §3.5 the block
key = bytes(range(32))
nonce = bytes.fromhex("000000090000004a00000000")
st = chacha_state(key, 1, nonce)
show("§3.5", f"'expa' = {hx(b'expa')}, read little-endian: 0x{st[0]:08x}; the four: "
             + " ".join(f"{w:08x}" for w in st[:4]))
show("§3.5", f"state: 4 + 8 + 1 + 3 = {4 + 8 + 1 + 3} words of 4 bytes = {16 * 4} bytes")
show("§3.5", f"key bytes 00 01 02 03 -> word 4 = 0x{st[4]:08x}; counter 1 -> word 12 = 0x{st[12]:08x}; "
             f"nonce 00 00 00 09 -> word 13 = 0x{st[13]:08x}")
show("§3.5", f"20 rounds = 10 column rounds + 10 diagonal rounds = {20 * 4} quarter rounds = {20 * 4 * 12} small steps")
w = rounds(st)
show("§3.5", f"after 20 rounds, word 0 = 0x{w[0]:08x}; plus the start 0x{st[0]:08x} = 0x{(w[0] + st[0]) & M32:08x}")
blk = block(key, 1, nonce)
show("§3.5", f"block, first 16 bytes: {hx(blk[:16])}")
show("§3.5", f"block, last 16 bytes:  {hx(blk[48:])}")
show("§3.5", f"one counter, 64 bytes; 2^32 counters x 64 bytes = {2 ** 32 * 64:,} bytes = {2 ** 32 * 64 // 2 ** 30} GiB"
     .replace(" x ", " × "))

# §3.6 Poly1305: the small clock
show("§3.6", f"the 13-hour clock: 15 = 13 + 2 -> {15 % 13}; 30 = 26 + 4 -> {30 % 13}")
r_, s_ = 5, 9


def toy_tag(msg, r=r_, s=s_, out=None):
    acc = 0
    for mm in msg:
        new = (acc + mm) * r % 13
        if out is not None:
            show("§3.6", f"  ({acc} + {mm}) × {r} = {(acc + mm) * r}, on the clock {new}")
        acc = new
    return acc, (acc + s) % 16


acc, t = toy_tag([3, 1, 4], out=True)
show("§3.6", f"  plus s: ({acc} + {s_}) mod 16 = {t}: the tag of 3, 1, 4 is {t}")
show("§3.6", f"the polynomial: 5^3 = 5 × 5 × 5 = {5 ** 3}; 3 × 5^3 + 1 × 5^2 + 4 × 5 = {3 * 125} + {25} + {20} "
             f"= {3 * 125 + 25 + 20} = {420 // 13} × 13 + {420 % 13}: on the clock {420 % 13}")
acc2, t2 = toy_tag([3, 2, 4], out=True)
show("§3.6", f"  plus s: ({acc2} + {s_}) mod 16 = {t2}: Manav's 3, 2, 4 needs tag {t2}, not {t}")
one = list(range(13))
both = [r for r in range(13) if (toy_tag([3, 2, 4], r, (t - toy_tag([3, 1, 4], r, 0)[0]) % 16)[1]) == t2]
show("§3.6", f"one tag seen: every r from 0 to 12 has an s that fits it: {len(one)} candidates")
show("§3.6", f"two tags under one key, the cards 3, 1, 4 (tag {t}) and 3, 2, 4 (tag {t2}): the r that fit both: {both}")
for rr in both:
    ss = (t - toy_tag([3, 1, 4], rr, 0)[0]) % 16
    show("§3.6", f"  r = {rr}, s = {ss}: 3, 1, 4 -> {toy_tag([3, 1, 4], rr, ss)[1]}, 3, 2, 4 -> {toy_tag([3, 2, 4], rr, ss)[1]}")
show("§3.6", f"2^130 - 5 = {P:,} = 0x{P:x}")
pk = bytes.fromhex("85d6be7857556d337f4452fe42d506a8" "0103808afb0db2fd4abff6af4149f51b")
r, s, steps, tag = poly_steps(pk, b"Cryptographic Forum Research Group")
show("§3.6", f"r clamped = 0x{r:x}; s = 0x{s:x}")
show("§3.6", f"34 bytes = 16 + 16 + 2: three blocks")
for i, (n, a) in enumerate(steps, 1):
    show("§3.6", f"block {i} with its 01: 0x{n:x}; acc = 0x{a:x}")
show("§3.6", f"tag: {hx(tag)}")

# §3.7 the sealed pouch (RFC 8439 2.8.2)
k2 = bytes(range(0x80, 0xA0))
n2 = bytes.fromhex("070000004041424344454647")
aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
      b"for the future, sunscreen would be it.")
otk = block(k2, 0, n2)[:32]
ct = chacha(k2, 1, n2, pt)
macd = aad + pad16(aad) + ct + pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
_, _, _, tag = poly_steps(otk, macd)
show("§3.7", f"one-time key = block 0, first 32 bytes: {hx(otk[:8])} ...")
show("§3.7", f"plaintext {len(pt)} bytes; ChaCha20 from block 1: {hx(ct[:8])} ...")
show("§3.7", f"Poly1305 reads: {len(aad)} + {len(pad16(aad))} zeros = {len(aad) + len(pad16(aad))}; "
             f"{len(ct)} + {len(pad16(ct))} zeros = {len(ct) + len(pad16(ct))} = {(len(ct) + len(pad16(ct))) // 16} × 16; "
             f"8 + 8 = 16; 16 + 128 + 16 = {len(macd)} bytes")
show("§3.7", f"tag: {hx(tag)}")
show("§3.7", f"sealed: {len(ct)} + 16 = {len(ct) + 16} bytes")

# §3.8 the protocol's nonce
def wg_nonce(n):
    return b"\0" * 4 + n.to_bytes(8, "little")


show("§3.8", f"counter 1:   {hx(wg_nonce(1))}")
show("§3.8", f"counter 258 = 0x0102 = 1 × 256 + 2: {hx(wg_nonce(258))}")
show("§3.8", f"RFC 2.8.2's nonce: {hx(n2)} (07 00 00 00, then 40 ... 47)")

# §3.9 a stopwatch on the seal
show("§3.9", f"all tags: 2^128 = {2 ** 128:,}")
show("§3.9", f"byte by byte with a stopwatch: 16 × 256 = {16 * 256:,} tries at most, about 16 × 128 = {16 * 128:,}")
good = bytes.fromhex("b0569f88")
bad = bytes.fromhex("b0569f89")
diff = 0
for i, (x, y) in enumerate(zip(good, bad), 1):
    diff |= x ^ y
    show("§3.9", f"byte {i}: {x:02x} XOR {y:02x} = {x ^ y:02x}; diff so far {diff:02x}")
show("§3.9", f"diff = {diff:02x}, not 00: refused")

# §3.10 the sealed tunnel
show("§3.10", f"ping sealed: 8 + 84 + 16 = {8 + 84 + 16} bytes; on the cable 20 + 8 + 108 = {20 + 8 + 108}")
show("§3.10", f"Ekta's 'length' from tcpdump is the UDP payload: {108} = 0x{108:02x}; she cannot read {108 - 8}")
show("§3.10", f"naked was 20 + 8 + 84 = {20 + 8 + 84}; the seal adds {136 - 112} = 8 + 16")
show("§3.10", f"TUN limit: 1,500 - 28 - 8 - 16 = {1500 - 28 - 8 - 16}")
show("§3.10", f"a full {1448}-byte card: 20 + 8 + 8 + 1,448 + 16 = {20 + 8 + 8 + 1448 + 16}")

# §3.11 hop by hop: the first sealed ping on the VM's one clock
# (results/raw/ch03-hops.txt)
t0 = 135261
hops = [("Ira's TUN, pouch0, out", 135261), ("Ira's cable, eth0, out", 135309),
        ("Raghav's cable, eth0, in", 135310), ("Raghav's TUN, pouch0, in", 135332),
        ("Raghav's TUN, the reply out", 135338), ("Raghav's cable, reply out", 135350),
        ("Ira's cable, reply in", 135352), ("Ira's TUN, the reply in", 135366)]
for place, t in hops:
    show("§3.11", f"{place}: .{t} - .{t0} = {t - t0} µs = {(t - t0) / 1000:.3f} ms")
show("§3.11", f"pouch's share: 48 + (71 - 49) + (89 - 77) + (105 - 91) = 48 + 22 + 12 + 14 = {48 + 22 + 12 + 14} µs of 105")
show("§3.11", f"chapter 2's naked trip (its run): 38, 20, 24 and 521 µs, {38 + 20 + 24 + 521} µs of 610")

# §3.13 what the seal costs (results/raw/ch03-speed.txt, ch03-timing.txt)
show("§3.13", f"a MiB is 2^20 = {2 ** 20:,} bytes; a MB is 1,000,000")
show("§3.13", f"1,448-byte cards at 563 MB/s: 563,000,000 / 1,448 = {563e6 / 1448:,.0f} cards a second")
show("§3.13", f"one 84-byte seal at 268 MB/s: 84 / 268,000,000 s = {84 / 268e6 * 1e6:.2f} µs")
show("§3.13", f"a round trip seals twice and opens twice: about 4 × 0.3 = {4 * 0.3:.1f} µs")
show("§3.13", f"naked medians 0.116, 0.130, 0.135 ms; sealed 0.150, 0.131, 0.134 ms: "
              f"sealed minus naked {0.150 - 0.116:+.3f}, {0.131 - 0.130:+.3f}, {0.134 - 0.135:+.3f} ms")
show("§3.13", f"the naked median moved 0.135 - 0.116 = {0.135 - 0.116:.3f} ms between runs")

# §3.14 the restart: same key, counter 0, same keystream (results/raw/ch03-restart.txt)
show("§3.14", f"bytes 0x28-0x29: de 2b before, 7e 4a after: de XOR 7e = {0xde ^ 0x7e:02x}, 2b XOR 4a = {0x2b ^ 0x4a:02x}: "
              f"the XOR of the two identity numbers")

if answers:
    print("-- answers --")
    m, k = 0b1001, 0b0110
    show("§3.15", f"1. {b4(m)} XOR {b4(k)} = {b4(m ^ k)}; Manav flips the top bit: {b4(m ^ k ^ 0b1000)}; "
                  f"Raghav reads {b4(m ^ k ^ 0b1000 ^ k)}")
    a3, t3 = toy_tag([2, 2, 4])
    show("§3.15", f"2. message 2, 2, 4, r = 5, s = 9: acc {a3}, tag {t3}")
    show("§3.15", f"3. counter 300 = 0x012c: {hx(wg_nonce(300))}; a 1,000-byte card on the cable: "
                  f"20 + 8 + 8 + 1,000 + 16 = {20 + 8 + 8 + 1000 + 16} bytes")
