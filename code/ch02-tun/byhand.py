#!/usr/bin/env python3
"""Chapter 2, "A network card made of software (TUN)": every number the
chapter works by hand, recomputed with nothing but Python's standard
library (Python 3.9 or newer). A second, independent calculator. One line
per worked step, in the chapter's order, each labelled with its section.
The "Your turn" answers print only with --answers.

    python3 ch02-tun/byhand.py [--answers]      (from the code folder)
"""
import sys


def show(section, text):
    print(f"{section} {text}")


def checksum(data):
    s = sum((data[i] << 8) | data[i + 1] for i in range(0, len(data), 2))
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    return 0xFFFF - s


# §2.1 the rule book: a prefix, checked on three addresses
show("§2.1", f"an address: 4 numbers × 8 bits = {4 * 8} bits; /24 is the first 3 × 8 = {3 * 8} bits")
show("§2.1", f"/24: 32 - 24 = {32 - 24} bits free")
for addr in ("10.9.0.2", "10.9.0.255", "10.9.1.2"):
    first3 = ".".join(addr.split(".")[:3])
    show("§2.1", f"{addr}: first three numbers {first3}, on 10.9.0.0/24: {'yes' if first3 == '10.9.0' else 'no'}")
show("§2.1", f"free bits double the houses: 1 bit 2, 2 bits {2 * 2}, 8 bits 2 × 2 × 2 × 2 × 2 × 2 × 2 × 2 = {2 ** 8}")
show("§2.1", f"default is 0.0.0.0/0: {32 - 0} bits free, every address matches; for 10.9.0.2, /24 beats /0 because 24 > 0")

# §2.3 the ping the TUN gave us (results/raw/ch02-vm-show.txt)
ping_head = bytes.fromhex("4500 0054 ef81 4000 4001 3713 0a09 0001 0a09 0002".replace(" ", ""))
show("§2.3", f"84 = 20 + 8 + 56: {20 + 8 + 56}")
show("§2.3", f"byte 0 45: version {0x45 >> 4}, header 5 × 4 = {5 * 4} bytes")
show("§2.3", f"bytes 2-3 00 54 = 5 × 16 + 4 = {0x54}")
show("§2.3", f"byte 8 40 = 4 × 16 = {0x40} hops; byte 9 01 = {0x01}, ICMP; addresses 0a = {0x0a}")
show("§2.3", f"byte 20 08 = {0x08}: echo request (a reply is 0)")
show("§2.3", f"ping's pattern starts at byte 20 + 8 + 16 = {20 + 8 + 16}, value 0x10 = {0x10}")
show("§2.3", f"pattern 0x10 = {0x10} to 0x37 = 3 × 16 + 7 = {0x37}: 55 - 16 + 1 = {0x37 - 0x10 + 1} bytes; data 16 + 40 = {16 + 40}")
total = sum((ping_head[i] << 8) | ping_head[i + 1] for i in range(0, 20, 2))
folded = (total & 0xFFFF) + (total >> 16)
show("§2.3", f"header check: the ten numbers add to {total:x}; fffe + 1 = {folded:x}; flipped {0xFFFF - folded:04x}")
show("§2.3", f"(the same by recipe: checksum over all 20 bytes = {checksum(ping_head):04x})")
show("§2.3", f"IPv6: first byte 0x60, first half-byte {0x60 >> 4}; IPv4 0x45: {0x45 >> 4}")

# §2.4 what each system puts in front
show("§2.4", f"Linux flags: IFF_TUN 0x0001 + IFF_NO_PI 0x1000 = {0x0001 + 0x1000:#06x}")
show("§2.4", f"packet information: type 08 00 = {0x0800} (IPv4), 86 dd = {0x86dd} (IPv6)")
show("§2.4", f"macOS AF_INET 2 = {(2).to_bytes(4, 'big').hex(' ')}")
show("§2.4", f"macOS AF_INET6 30 = 1 × 16 + 14 = {(30).to_bytes(4, 'big').hex(' ')}")
show("§2.4", f"Linux AF_INET6 10 = {(10).to_bytes(4, 'big').hex(' ')}")
show("§2.4", f"0x45 >> 4 = {0x45 >> 4}; a utun read of the ping: 4 + 84 = {4 + 84} bytes")

# §2.5 the naked tunnel
show("§2.5", f"on the cable: 20 + 8 + 84 = {20 + 8 + 84} bytes")

# §2.6 hop by hop: one ping on the VM's one clock (results/raw/ch02-hops.txt)
show("§2.6", f"Ekta's bytes: 0x70 = 7 × 16 = {0x70}; c0 = 12 × 16 = {0xc0}; 0x5c = 5 × 16 + 12 = {0x5c} = 8 + 84")
t0 = 901787
hops = [("Ira's TUN, pouch0, out", 901787), ("Ira's cable, eth0, out", 901825),
        ("Raghav's cable, eth0, in", 901826), ("Raghav's TUN, pouch0, in", 901846),
        ("Raghav's TUN, the reply out", 901851), ("Raghav's cable, reply out", 901875),
        ("Ira's cable, reply in", 901876), ("Ira's TUN, the reply in", 902397)]
for place, t in hops:
    show("§2.6", f"{place}: .{t} - .{t0} = {t - t0} µs = {(t - t0) / 1000:.3f} ms")
d = [b - a for (_, a), (_, b) in zip(hops, hops[1:])]
show("§2.6", "steps: " + ", ".join(str(x) for x in d) + " µs")
show("§2.6", f"pouch's share, out and in on both sides: 38 + 20 + 24 + 521 = {38 + 20 + 24 + 521} µs of 610")
show("§2.6", f"the cable and the systems: 610 - 603 = {610 - 603} µs; 521 / 38 = {521 / 38:.1f}")

# §2.7 Manav's byte
show("§2.7", f"0x4d = 4 × 16 + 13 = {0x4d}, the letter {chr(0x4d)}")
show("§2.7", f"byte 44 is ping data byte 44 - 28 = {44 - 28} ('#16')")

# §2.8 Raghav's quick fix
show("§2.8", f"with packet information: 4 + 84 = {4 + 84} bytes; on the cable 20 + 8 + 88 = {20 + 8 + 88}")

# §2.9 the biggest card
show("§2.9", f"through a TUN taking 1500: 1500 + 28 = {1500 + 28} on the cable, more than 1500")
show("§2.9", f"ping -s 1472: 20 + 8 + 1472 = {20 + 8 + 1472} bytes inside")
show("§2.9", f"1500 - 20 - 8 = {1500 - 20 - 8}: the biggest inner card that fits")
show("§2.9", f"through a TUN taking 1472: first piece 1468 = 20 + {1468 - 20}, second 52 = 20 + {52 - 20}")
show("§2.9", f"1448 = {1448 // 8} × 8; 1448 + 32 = {1448 + 32} = 8 + 1472")
show("§2.9", f"first piece on the cable: 1468 + 28 = {1468 + 28}")

# §2.10 timing (results/raw/ch02-timing.txt, ms)
plain = [0.008, 0.023, 0.023]
tunnel = [0.083, 0.093, 0.131]
slowest = [0.167, 0.208, 0.332]
for r in range(3):
    show("§2.10", f"run {r + 1}: tunnel {tunnel[r]:.3f} - plain {plain[r]:.3f} = {tunnel[r] - plain[r]:.3f} ms; "
         f"tunnel / plain = {tunnel[r] / plain[r]:.1f}; slowest / median = {slowest[r] / tunnel[r]:.1f}")
show("§2.10", f"slowest tunnel median / fastest: 0.131 / 0.083 = {0.131 / 0.083:.2f}")

if "--answers" in sys.argv:
    print("-- answers --")
    show("§2.13 1.", f"an IPv6 packet: macOS {(30).to_bytes(4, 'big').hex(' ')}; Linux packet information 00 00 86 dd")
    show("§2.13 2.", f"TUN taking 1400: biggest card on the cable 1400 + 28 = {1400 + 28}")
    show("§2.13 3.", f"ping -s 100: inside 20 + 8 + 100 = {20 + 8 + 100}; on the cable {20 + 8 + 128}")
