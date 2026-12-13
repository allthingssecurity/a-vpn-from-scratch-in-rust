#!/usr/bin/env python3
"""Chapter 1, "What the station Wi-Fi sees": every number the chapter works
by hand, recomputed with nothing but Python's standard library. A second,
independent calculator: a bug in pouch's Rust cannot both make a number and
confirm it. One line per worked step, in the chapter's order, each labelled
with its section. The "Your turn" answers print only with --answers.

    python3 code/ch01-station-wifi/byhand.py [--answers]
"""
import sys


def show(section, text):
    print(f"{section} {text}")


def hexb(bs):
    return " ".join(f"{b:02x}" for b in bs)


def words16(header):
    return [(header[i] << 8) | header[i + 1] for i in range(0, len(header), 2)]


def checksum(header):
    s = sum(words16(header))
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    return 0xFFFF - s


def inner_card(src_ip, src_port, dst_ip, dst_port, text):
    total = 20 + 8 + len(text)
    h = bytes([0x45, 0x00]) + total.to_bytes(2, "big") + bytes(4) + bytes([64, 17, 0, 0])
    h += bytes(src_ip) + bytes(dst_ip)
    c = checksum(h)
    h = h[:10] + c.to_bytes(2, "big") + h[12:]
    udp = src_port.to_bytes(2, "big") + dst_port.to_bytes(2, "big")
    udp += (8 + len(text)).to_bytes(2, "big") + bytes(2)
    return h + udp + text


IRA_IN, PRESS_IN = [10, 9, 0, 1], [10, 9, 0, 2]

# 1.2 An address: four numbers, one byte each
show("§1.2", "an address is 4 bytes; each byte holds 0 to 255, so 256 values")
show("§1.2", f"256 × 256 × 256 × 256 = {256**4:,} addresses")
show("§1.2", f"hex: 0a = 0 × 16 + 10 = {0*16+10}; ff = 15 × 16 + 15 = {15*16+15}")
show("§1.2", f"10.9.0.1 as bytes = {hexb(IRA_IN)}")

# 1.3 Ports: two bytes
plain = "Is Revati's proof ready?".encode()
show("§1.3", f"the text \"Is Revati's proof ready?\" is {len(plain)} bytes")
show("§1.3", f"7701 ÷ 256 = {7701 // 256}, remainder {7701 % 256}: 7701 = 30 × 256 + 21 = {30*256+21}")
show("§1.3", f"30 = 1 × 16 + 14 = 0x{30:02x}; 21 = 1 × 16 + 5 = 0x{21:02x}; so 7701 = 0x{7701:04x}")
show("§1.3", f"7700 = 0x{7700:04x}")
show("§1.3", f"a port is 2 bytes: 256 × 256 = {256*256:,} numbers, 0 to {256*256-1:,}")
show("§1.3", f"UDP length = 8 + {len(plain)} = {8+len(plain)} = 2 × 16 = 0x{8+len(plain):04x}")

# 1.3 The plain card
show("§1.3", f"UDP card = 8 + {len(plain)} = {8+len(plain)} bytes")
show("§1.3", f"on the wire = 20 + 8 + {len(plain)} = {20+8+len(plain)} bytes")
show("§1.3", f"first byte: I = {ord('I')} = 4 × 16 + 9 = 0x{ord('I'):02x}")

# 1.4 One card, hop by hop: arithmetic, not measurement
bits = (20 + 8 + len(plain)) * 8
show("§1.4", f"52 bytes × 8 = {bits} bits")
air_ms = bits / 10_000_000 * 1000
show("§1.4", f"{bits} bits at 10,000,000 bits a second = {air_ms:.4f} ms, about 0.04 ms")
glass_ms = 200 / 200
show("§1.4", f"200 km of glass at 200 km per ms = {glass_ms:.0f} ms")
show("§1.4", f"at the gate: 0.04 + 1 = {0.04 + glass_ms:.2f} ms")
show("§1.4", "hops left: 64 at the laptop, 64 − 1 = 63 after Ekta's Wi-Fi box, 63 − 1 = 62 after the router in Nashik")

# 1.6 The inner card, byte by byte
text = b"send revati-v3.pdf"
card = inner_card(IRA_IN, 40000, PRESS_IN, 9000, text)
show("§1.6", f"the text \"send revati-v3.pdf\" is {len(text)} bytes")
show("§1.6", f"inner card = 20 + 8 + {len(text)} = {len(card)} bytes = 0x{len(card):04x}")
show("§1.6", f"0x2e = 2 × 16 + 14 = {2*16+14}")
show("§1.6", f"0x45: version 4; header 5 groups of 4 bytes, 5 × 4 = {5*4} bytes")
show("§1.6", f"0x40 = 4 × 16 = {0x40} hops; 0x11 = 16 + 1 = {0x11} (UDP)")
show("§1.6", f"40000 = 156 × 256 + 64 = {156*256+64}; 156 = 9 × 16 + 12 = 0x{156:02x}, 64 = 4 × 16 = 0x{64:02x}; 0x{40000:04x}")
show("§1.6", f"9000 = 35 × 256 + 40 = {35*256+40}; 35 = 2 × 16 + 3 = 0x{35:02x}, 40 = 2 × 16 + 8 = 0x{40:02x}; 0x{9000:04x}")
show("§1.6", f"UDP length = 8 + {len(text)} = {8+len(text)} = 1 × 16 + 10 = 0x{8+len(text):04x}")
show("§1.6", f"s = {ord('s')} = 7 × 16 + 3 = 0x{ord('s'):02x}")

# 1.6 The checksum, with dadaji's pencil
zeroed = card[:10] + bytes(2) + card[12:20]
ws = words16(zeroed)
show("§1.6", "the header as ten 2-byte numbers: " + " ".join(f"{w:04x}" for w in ws))
running = 0
for w in ws:
    if w == 0:
        continue
    before = running
    running += w
    show("§1.6", f"  + {w:04x} = {running:04x}")
    if before == 0x853F:
        show("§1.6", f"  (f + 9 = 15 + 9 = {15+9} = 16 + 8: write 8, carry 1; 3 + 0 + 1 = 4; python3: {hex(0x853f + 0x0a09)})")
    if before == 0x8F49 and w == 0x0A09:
        show("§1.6", f"  (9 + 9 = {9+9} = 16 + 2: write 2, carry 1; f + a = 15 + 10 = {15+10} = 16 + 9: write 9, carry 1; python3: {hex(0x8f49 + 0x0a09)})")
show("§1.6", f"no carry: the sum {running:04x} fits in four hex digits")
show("§1.6", f"9 = {9:04b} in bits; flipped {15-9:04b} = {15-9} = f − 9")
show("§1.6", "flip each digit from f: " + ", ".join(f"f−{d} = {15-int(d,16):x}" for d in f"{running:04x}"))
show("§1.6", f"flip every bit: ffff − {running:04x} = {0xFFFF - running:04x}")
show("§1.6", f"the receiver's check: {running:04x} + {0xFFFF - running:04x} = {running + 0xFFFF - running:04x}, flipped = 0000")
show("§1.6", "the inner card:")
for i in range(0, len(card), 16):
    show("§1.6", f"  {i:04x}  {hexb(card[i:i+16])}")

# 1.7 The outer card around it
show("§1.7", f"on the wire = 20 + 8 + {len(card)} = {20+8+len(card)} bytes = 0x{20+8+len(card):04x}")
show("§1.7", f"the tunnel costs 20 + 8 = 28 bytes a card: {20+8+len(card)} − {len(card)} = {28}")

# 1.8 The Mac's outer card, as tcpdump printed it (results/raw/ch01-ekta-capture.txt)
show("§1.8", f"outer total 0x4a = 4 × 16 + 10 = {0x4a}")
show("§1.8", f"c0 = 12 × 16 = {0xc0}; a8 = 10 × 16 + 8 = {0xa8}; 40 = {0x40}: c0a8 4001 = 192.168.64.1")
show("§1.8", f"outer UDP card = 8 + {len(card)} = {8+len(card)} = 3 × 16 + 6 = 0x{8+len(card):04x}")
outer = bytes.fromhex("4500004ae21600004011" "0000" "c0a84001c0a84002")
show("§1.8", f"the Mac's outer header checksum, by the same recipe: {checksum(outer):04x} (tcpdump: 9738)")

# 1.8 Manav's card
forged_text = b"print 500 of revati-v3"
forged = inner_card(IRA_IN, 40000, PRESS_IN, 9000, forged_text)
show("§1.8", f"Manav's text is {len(forged_text)} bytes: inner card 20 + 8 + {len(forged_text)} = {len(forged)} = 3 × 16 + 2 = 0x{len(forged):04x}, on the wire {len(forged)+28}")
show("§1.8", f"his sum: {running:04x} − 002e + 0032 = {running - 0x2e + 0x32:04x}; flipped {checksum(forged[:10] + bytes(2) + forged[12:20]):04x}")

# 1.9 How much the timings vary (results/raw/ch01-roundtrip-*.txt)
show("§1.9", f"loopback medians 146 and 66 µs: 146 / 66 = {146/66:.1f} times")
show("§1.9", f"the VM's slowest card in run 1, 2,159 µs, against its median 94 µs: {2159/94:.0f} times")
show("§1.9", f"the arithmetic trip of §1.4, 1.04 ms = 1,040 µs, against the VM's slowest median 94 µs: {1040/94:.0f} times")

if "--answers" in sys.argv[1:]:
    print("-- answers --")
    v4 = inner_card(IRA_IN, 40000, PRESS_IN, 9000, b"send revati-v4.pdf")
    show("§1.10 (1)", f"\"send revati-v4.pdf\" is {len(b'send revati-v4.pdf')} bytes: checksum {v4[10]:02x}{v4[11]:02x}, the same; the sum never reads the text")
    ok = inner_card(IRA_IN, 40000, PRESS_IN, 9000, b"ok")
    s2 = running - 0x2e + len(ok)
    show("§1.10 (2)", f"\"ok\": inner card 20 + 8 + 2 = {len(ok)} = 0x{len(ok):04x}; sum {running:04x} − 002e + 001e = {s2:04x}; flipped {0xFFFF - s2:04x}; on the wire {len(ok)+28}")
    show("§1.10 (3)", f"18 of 74 bytes are the text: 18 / 74 = {18/74*100:.1f}%")
