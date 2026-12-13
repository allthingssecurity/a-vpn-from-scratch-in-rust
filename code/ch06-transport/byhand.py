#!/usr/bin/env python3
"""Chapter 6, "Letters in the pouch": every number the chapter works by
hand, recomputed with nothing but Python's standard library (Python 3.9 or
newer). A second, independent calculator: the transport letter is sealed
again here with ChaCha20-Poly1305 written from RFC 8439's text, the padding
and the sizes are worked out, and the replay window (the tiny ring of 3
blocks of 4 bits, then the real one of 128 blocks of 64) is run again with
Python's own whole numbers. One line per worked step, in the chapter's
order, each labelled with its section. The "Your turn" answers print only
with --answers.

    python3 code/ch06-transport/byhand.py [--answers]
"""
import struct
import sys

M32 = 0xFFFFFFFF


def show(section, text):
    print("%s %s" % (section, text))


# --- ChaCha20-Poly1305, from RFC 8439's text (as in chapter 5) -------------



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




# --- §6.1: the letter --------------------------------------------------------

def ping():
    """The 84-byte ping from 10.9.0.1 to 10.9.0.2 (echo request, id 0x0b0b,
    sequence 1, data 0..55), with both of its sums."""
    def csum(b):
        if len(b) % 2:
            b += b"\x00"
        s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return (~s) & 0xFFFF
    icmp = bytearray([8, 0, 0, 0, 0x0B, 0x0B, 0, 1]) + bytes(range(56))
    icmp[2:4] = struct.pack("!H", csum(bytes(icmp)))
    ip = bytearray([0x45, 0, 0, 84, 0, 0, 0, 0, 64, 1, 0, 0,
                    10, 9, 0, 1, 10, 9, 0, 2])
    ip[10:12] = struct.pack("!H", csum(bytes(ip)))
    return bytes(ip) + bytes(icmp)


def round16(n):
    return (n + 15) // 16 * 16


def padded(n, mtu):
    return min(round16(n), max(mtu, n))


def letter(key, receiver, counter, packet, mtu):
    head = bytes([4, 0, 0, 0]) + struct.pack("<IQ", receiver, counter)
    body = packet + bytes(padded(len(packet), mtu) - len(packet))
    return head + aead_seal(key, counter, body, b"")


# --- the replay window: RFC 6479's ring, any size ---------------------------

class Ring:
    def __init__(self, blocks, bits):
        self.blocks, self.bits = blocks, bits
        self.size = (blocks - 1) * bits
        self.ring = [0] * blocks
        self.top = 0

    def check(self, c):
        block = c // self.bits
        new = c > self.top
        if new:
            cur = self.top // self.bits
            for b in range(cur + 1, cur + min(block - cur, self.blocks) + 1):
                self.ring[b % self.blocks] = 0
            self.top = c
        elif self.top - c > self.size:
            return "older than the window: refused"
        i, bit = block % self.blocks, 1 << (c % self.bits)
        if self.ring[i] & bit:
            return "seen before: refused"
        self.ring[i] |= bit
        if new or c == self.top:
            return "new, taken"
        return "late, inside the window, taken"

    def picture(self):
        return " ".join("".join("1" if b >> i & 1 else "0"
                                for i in range(self.bits))
                        for b in self.ring)


def manav(n):
    """Letters 1..n, letter k with counter k - 1: every 11th dropped, every
    7th held back until the next, every 5th sent twice."""
    out, held = [], None
    for k in range(1, n + 1):
        c = k - 1
        if k % 11 == 0:
            continue
        if k % 7 == 0:
            held = c
            continue
        out.append(c)
        if k % 5 == 0:
            out.append(c)
        if held is not None:
            out.append(held)
            held = None
    return out


def main():
    answers = "--answers" in sys.argv[1:]

    # §6.1 the letter, field by field
    show("§6.1", "open part: type 1 + reserved 3 + receiver index 4 + counter 8 = %d" % (1 + 3 + 4 + 8))
    show("§6.1", "on top of the packet: 16 open + 16 seal = %d" % (16 + 16))
    show("§6.1", "the ping: 20 IPv4 + 8 ICMP + 56 data = %d" % (20 + 8 + 56))
    show("§6.1", "84 = 5 × 16 + %d, so it is sealed at 6 × 16 = %d" % (84 - 80, 6 * 16))
    show("§6.1", "letter: 16 + 96 + 16 = %d" % (16 + 96 + 16))
    show("§6.1", "on the wire: 128 + 8 UDP + 20 IPv4 = %d" % (128 + 8 + 20))
    key = bytes.fromhex("1ab0ea20c156596d82c0ba8b274404cdbbb146bf9d2413c5379d1c34f8e0b46f")
    receiver = 0x3367C675
    p = ping()
    show("§6.1", "the ping's bytes: %s" % p.hex())
    m = letter(key, receiver, 0, p, 1440)
    show("§6.1", "receiver index 0x%08x is written lowest byte first: %s" % (receiver, m[4:8].hex()))
    show("§6.1", "counter 0: %s" % m[8:16].hex())
    show("§6.1", "packet, sealed (96): %s" % m[16:112].hex())
    show("§6.1", "seal (16): %s" % m[112:].hex())
    show("§6.1", "the nonce for counter 0: %s" % nonce_of(0).hex())
    show("§6.1", "the same ping, counter 1, first 16 sealed bytes: %s" % letter(key, receiver, 1, p, 1440)[16:32].hex())
    e = letter(key, receiver, 2, b"", 1440)
    show("§6.1", "the empty letter, counter 2, %d bytes: %s" % (len(e), e.hex()))

    # §6.2 padding
    mtu = 1500 - 20 - 8 - 32
    for n in (81, 84, 88, 93, 96):
        show("§6.2", "Ekta's page: packet %d -> without padding %d + 32 + 28 = %d, with padding %d"
             % (n, n, n + 60, padded(n, mtu) + 60))
    show("§6.2", "packets of 81 to 96 bytes all leave as %d bytes on the wire" % (96 + 60))
    for n in (0, 1, 28, 84, 85, 100, 1000, 1439, 1440):
        pad = padded(n, mtu)
        show("§6.2", "packet %4d -> sealed at %4d -> letter %4d -> wire %4d" % (n, pad, pad + 32, pad + 60))
    show("§6.2", "the MTU inside: 1500 - 20 - 8 - 32 = %d = %d × 16" % (mtu, mtu // 16))
    show("§6.2", "the most padding ever added: %d bytes" % 15)

    # §6.4 the tiny ring
    r = Ring(3, 4)
    show("§6.4", "tiny ring: 3 blocks of 4 bits = %d bits; window (3 - 1) × 4 = %d" % (3 * 4, r.size))
    for c in (0, 1, 2, 4, 3, 3, 9, 5, 1, 12, 6, 1):
        v = r.check(c)
        show("§6.4", "counter %2d: %-31s top %2d  ring %s" % (c, v, r.top, r.picture()))
    show("§6.4", "by pencil, 3 after 4: 4 - 3 = %d, not more than 8; line 3 blank: taken, late" % (4 - 3))
    show("§6.4", "by pencil, 3 again: 4 - 3 = %d; line 3 ticked: a copy, refused" % (4 - 3))
    show("§6.4", "by pencil, 1 at top 9: 9 - 1 = %d, not more than 8; line 1 ticked: a copy, refused" % (9 - 1))
    show("§6.4", "by pencil, 12: new; its page is page %d reused, rubbed out first" % (12 // 4 % 3 + 1))
    show("§6.4", "by pencil, 1 at top 12: 12 - 1 = %d, more than 8: too old, refused" % (12 - 1))
    show("§6.4", "at top 12 the window reaches back to 12 - 8 = %d" % (12 - 8))

    # §6.5 the real window
    show("§6.5", "the real ring: 128 blocks × 64 bits = %d bits = %d bytes" % (128 * 64, 128 * 8))
    show("§6.5", "window: (128 - 1) × 64 = %d" % (127 * 64))
    w = Ring(128, 64)
    for c in (0, 1, 1, 9000, 9000 - 8128, 9000 - 8129, 9000 - 8127, 5):
        show("§6.5", "counter %5d: %s" % (c, w.check(c)))
    show("§6.5", "9000 - 8128 = %d, 9000 - 8129 = %d" % (9000 - 8128, 9000 - 8129))
    show("§6.5", "the limit: 2^64 - 2^13 - 1 = %d" % (2**64 - 2**13 - 1))
    show("§6.5", "for the curious: the window's memory: 1024 + 8 for the top = %d bytes" % (1024 + 8))
    show("§6.5", "for the curious: a 32-bit kernel's window: 8192 - 32 = %d" % (8192 - 32))
    show("§6.5", "for the curious: the kernel's limit: (2^64 - 1) - 8128 - 1 = 2^64 - 8130 = %d" % (2**64 - 8130))

    # §6.8 one ping, hop by hop: tcpdump's times in results/raw/ch06-hops.txt
    hops = [("Ira's TUN card, the ping goes in", 411619), ("Ira's cable, the letter leaves", 411704),
            ("Raghav's cable, the letter arrives", 411712), ("the kernel's wg0, the ping comes out", 411738),
            ("the kernel's wg0, the reply goes in", 411744), ("Raghav's cable, the reply letter leaves", 411937),
            ("Ira's cable, it arrives", 411940), ("Ira's TUN card, the reply comes out", 412289)]
    for place, us in hops:
        show("§6.8", "%.3f ms, %s" % ((us - hops[0][1]) / 1000, place))
    show("§6.8", "pouch, ping to letter: %d µs; the kernel, letter to ping: %d µs; Ira's pouch, letter to reply: %d µs"
         % (411704 - 411619, 411738 - 411712, 412289 - 411940))

    # §6.9 Manav's schedule
    show("§6.9", "on paper: every 5th letter twice: letters 5 10 15 20, counters 4 9 14 19")
    show("§6.9", "on paper: every 7th held back: letters 7 14, counters 6 13")
    show("§6.9", "on paper: every 11th dropped: letter 11, counter 10")
    twice, held = [5, 10, 15, 20], [7, 14]
    show("§6.9", "on paper: 20 - 1 dropped = %d taken, %d of them late; %d copies refused"
         % (20 - 1, len(held), len(twice)))
    arrive = manav(20)
    show("§6.9", "Manav's twenty letters arrive as counters: %s" % " ".join(map(str, arrive)))
    w = Ring(128, 64)
    verdicts = [w.check(c) for c in arrive]
    taken = sum(1 for v in verdicts if v.endswith("taken"))
    late = sum(1 for v in verdicts if v.startswith("late"))
    show("§6.9", "%d arrivals: %d taken (%d late), %d copies refused, 1 dropped" % (len(arrive), taken, late, len(arrive) - taken))
    show("§6.9", "20 letters - 1 dropped = %d opened" % (20 - 1))

    # §6.10 Raghav's quick fixes
    top, kept, lost = None, 0, []
    for c in arrive:
        if top is not None and c <= top:
            lost.append(c)
        else:
            top, kept = c, kept + 1
    genuine = [c for c in lost if arrive.count(c) == 1]
    show("§6.10", "greater only: %d taken, %d refused, genuine letters lost: %s" % (kept, len(lost), " ".join(map(str, genuine))))
    seen = set()
    refused = 0
    for c in arrive:
        if c in seen:
            refused += 1
        seen.add(c)
    show("§6.10", "remember every counter: %d taken, %d refused, %d numbers kept" % (len(arrive) - refused, refused, len(seen)))
    show("§6.10", "10,000,000 counters × 8 bytes = %d bytes, at the very least" % (10000000 * 8))
    show("§6.10", "measured: (297728 - 2432) KiB = %d KiB = %d MiB, about %.1f bytes a counter" % (297728 - 2432, (297728 - 2432) // 1024, (297728 - 2432) * 1024 / 10000000))

    # §6.12 what a letter costs (the numbers from ch06-speed.txt)
    show("§6.12", "a copied letter 1: 75.99 / 0.09 = about %d times a copied letter" % round(75.99 / 0.09))
    show("§6.12", "letters 1 a second to fill one core: 1,000,000 / 75.99 = about %d" % round(1000000 / 75.99))

    if answers:
        print("-- answers --")
        pad = padded(1000, mtu)
        show("§6.13", "1. 1,000 bytes: sealed at %d, letter %d, on the wire %d" % (pad, pad + 32, pad + 60))
        r = Ring(3, 4)
        for c in (0, 1, 2, 4, 3, 3, 9, 5, 1, 12, 6, 1):
            r.check(c)
        show("§6.13", "2. after the run, counter 4: %s; counter 3: %s" % (r.check(4), r.check(3)))
        years = (2**64 - 2**13 - 1) / 1000000 / (365 * 24 * 3600)
        show("§6.13", "3. at a million letters a second: (2^64 - 2^13 - 1) / 1,000,000 / 31,536,000 = about %s years (a year is 365 × 24 × 3,600 seconds)" % format(int(years), ","))


if __name__ == "__main__":
    main()
