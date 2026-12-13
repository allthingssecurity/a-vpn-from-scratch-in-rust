#!/usr/bin/env python3
"""Chapter 16, "What goes wrong, and the close": every number the chapter
works by hand, worked again by a second, independent calculator. Python
3.9 or newer, standard library only. One line per step, in the chapter's
order.
    python3 code/ch16-what-goes-wrong/byhand.py [--answers]
"""
import sys


def p(section, text):
    print("%s %s" % (section, text))


def hexs(bs):
    return " ".join("%02x" % b for b in bs)


def route_bytes(net, bits, router):
    """One route in option 121 (RFC 3442): the prefix length, only the
    address bytes it needs, then the router's 4 bytes."""
    need = (bits + 7) // 8
    return [bits] + net[:need] + router


# 16.2 Manav's welcome note: option 121, byte by byte.
site, manav, ekta = [198, 51, 100, 80], [192, 0, 2, 3], [192, 0, 2, 254]
p("§16.2", "the length 32 in hex: 2 × 16 + 0 = %d, so %02x" % (2 * 16 + 0, 32))
p("§16.2", "198 = %d × 16 + %d, and %d is the hex digit %x: %02x" % (198 // 16, 198 % 16, 198 // 16, 198 // 16, 198))
p("§16.2", "198.51.100.80 in hex: %s" % hexs(site))
p("§16.2", "192.0.2.3 in hex: %s; 192.0.2.254: %s" % (hexs(manav), hexs(ekta)))
r1 = route_bytes(site, 32, manav)
p("§16.2", "route 1: 32 bits, 8 to a byte, need all 4 address bytes; 1 + 4 + 4 = %d bytes: %s" % (len(r1), hexs(r1)))
r2 = route_bytes([0, 0, 0, 0], 0, ekta)
p("§16.2", "route 2: 0 bits need no address bytes; 1 + 0 + 4 = %d bytes: %s" % (len(r2), hexs(r2)))
p("§16.2", "option 121's value: %d + %d = %d bytes: %s" % (len(r1), len(r2), len(r1 + r2), hexs(r1 + r2)))

# 16.3 Which rule wins.
p("§16.3", "chapter 9's rule 32764 skips only length-0 entries; Manav's entry has length 32, and 32 > 0: it is used")
p("§16.3", "on a Mac, chapter 9's routes are /1; Manav's /32 checks 32 bits, and 32 > 1: it wins")
p("§16.3", "Ekta's log of the leak: 3 requests + 3 replies + 1 card = 7 lines naming 198.51.100.80")
p("§16.3", "Manav's capture: (3 requests + 1 card) in and out = 4 × 2 = 8 lines; the replies go straight to Ira")
t0, t_out, t_ekta, t_reply = 293871, 293877, 293877, 293880  # µs digits of the captures' times
p("§16.3", "the first leaked ping, after Manav's capture saw it come in: out of Manav's laptop %d - %d = %d µs, at Ekta's router %d µs, the reply %d µs" % (
    t_out, t0, t_out - t0, t_ekta - t0, t_reply - t0))
proof = "Revati's card, proof v8: the map to the lawn"
p("§16.3", "the proof's words: %d bytes" % len(proof.encode()))
p("§16.3", "tcpdump's length 64 = 8 + 56, the ICMP part; with the 20-byte IP header, 20 + 64 = %d bytes" % (20 + 64))

# 16.4 The kill switch.
ping = 20 + 8 + 56
card = 20 + 8 + len(proof.encode())
p("§16.4", "one ping: 20 + 8 + 56 = %d bytes; the card: 20 + 8 + %d = %d bytes" % (ping, len(proof.encode()), card))
p("§16.4", "dropped: 3 pings + 1 card = 4 packets, 3 × %d + %d = %d bytes" % (ping, card, 3 * ping + card))
for name, inner in (("a ping", ping), ("the card", card)):
    padded = (inner + 15) // 16 * 16
    p("§16.4", "%s sealed (chapter 6): %d padded to %d, + 16 + 16 = %d, + 28 = %d bytes on the wire" % (
        name, inner, padded, padded + 32, padded + 32 + 28))

# 16.5 The counter.
p("§16.5", "the counter 2^32 + 5 = %s, kept in 8 bytes; in 4 it would wrap to 5" % format((1 << 32) + 5, ","))

# 16.7 Manav's fuzzer.
doors, each = 16, 1000000
p("§16.7", "%d doors × %s inputs = %s inputs" % (doors, format(each, ","), format(doors * each, ",")))
# The type is four bytes.
t = [0x01, 0x00, 0x00, 0x00]
p("§16.7", "01 00 00 00, lowest byte first: %d" % int.from_bytes(bytes(t), "little"))
t2 = [0x01, 0x00, 0x80, 0x00]
p("§16.7", "byte 2 counts in 256 × 256 = %s; 01 00 80 00: 1 + 128 × 65,536 = %s, not 1" % (
    format(256 * 256, ","), format(int.from_bytes(bytes(t2), "little"), ",")))

p("§16.7", "before the fix: 75,157 panics in 1,000,000 inputs = %.1f in every hundred" % (75157 / each * 100))
p("§16.7", "a 28-byte input: 28 - 32 = %d, below zero" % (28 - 32))
for name, before, after in (("letter 1, mac1 refitted", 31654, 29212),
                            ("letter 3", 12675, 7779), ("letter 4", 7687, 5056)):
    p("§16.7", "%s accepted: %s before, %s after: %s fewer" % (
        name, format(before, ","), format(after, ","), format(before - after, ",")))

# 16.8 Keys on disk.
p("§16.8", "mode 600: owner 6 = 4 (read) + 2 (write); group 0; others 0: -rw-------")
p("§16.8", "a stolen laptop with pouch running: the last 180 s of letters, chapter 7's furnace")

# 16.9 What Ekta still sees: chapter 15's round, on the wire.
p("§16.9", "chapter 15's round: 1,264 + 28 = %s and 1,168 + 28 = %s bytes on the wire" % (
    format(1264 + 28, ","), format(1168 + 28, ",")))

# 16.10 CERT-In's directions, 28 April 2022.
p("§16.10", "records kept 5 years; logs kept 180 days; incidents reported within 6 hours; in force 60 days after 28 April 2022")

# 16.12 The whole pouch.
p("§16.12", "pouch/src: 34 files, 14,541 lines by wc -l; 11,919 not blank and not a // comment; 11,634 of them outside x25519.rs (copied)")
p("§16.12", "tests: 121 + 9 + 2 + 3 + 4 + 30 = %d passed (and two empty groups), 0 failed, 1 ignored" % (121 + 9 + 2 + 3 + 4 + 30))
p("§16.12", "NIST's ML-KEM cases (chapter 15): 75 + 165 = %d" % (75 + 165))

if "--answers" in sys.argv:
    print("-- answers --")
    a1 = route_bytes([198, 51, 100, 0], 24, manav)
    p("§16.13", "1. 198.51.100.0/24 via 192.0.2.3: 24 bits, 8 to a byte, need 3 address bytes; 1 + 3 + 4 = %d bytes: %s" % (len(a1), hexs(a1)))
    p("§16.13", "2. 128.0.0.0/2 checks 2 bits, and 2 > 1: every address from 128.0.0.0 to 191.255.255.255 leaves around the tunnel, 2^30 = %s" % format(2 ** 30, ","))
    p("§16.13", "3. mode 640: owner 4 + 2 = 6, group 4 (read): anyone in the file's group can read the key; 600 lets only the owner")
