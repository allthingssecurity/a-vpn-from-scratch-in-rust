#!/usr/bin/env python3
"""Chapter 11, "Ganpat kaka's register (NAT)": every number the chapter works by hand, in the order the chapter
shows them. Python 3.9 or newer, standard library only. A second, independent calculator: pouch's Rust makes the
bytes in the lab, this script works them out again.
    python3 code/ch11-nat/byhand.py            # the worked steps
    python3 code/ch11-nat/byhand.py --answers  # and the "Your turn" answers
"""
import ipaddress
import sys
import zlib

MAGIC = 0x2112A442
FP_XOR = 0x5354554E

# The transaction ID of Raghav's first question in the lab (results/raw/ch11-stun.txt), from the book's fixed seed.
TID = bytes.fromhex("aa2ece572e5374cd68ef1f77")


def hx(b):
    return " ".join(f"{x:02x}" for x in b)


def size(net):
    n = ipaddress.ip_network(net)
    return n.num_addresses, n[0], n[-1]


# §11.1 the three private ranges (RFC 1918) and how many addresses each holds: the free numbers multiplied
for net, sum_text, product in [("10.0.0.0/8", "256 × 256 × 256", 256 * 256 * 256),
                               ("172.16.0.0/12", "16 × 256 × 256", 16 * 256 * 256),
                               ("192.168.0.0/16", "256 × 256", 256 * 256)]:
    count, first, last = size(net)
    assert count == product
    print(f"§11.1 {net}: {sum_text} = {product:,} addresses, {first} to {last}")

# §11.2 the shared address space (RFC 6598)
count, first, last = size("100.64.0.0/10")
print(f"§11.2 100.64.0.0/10: the second number runs 64 to 127 ({64:08b} to {127:08b}): {127 - 64 + 1} values")
assert count == 64 * 256 * 256
print(f"§11.2 64 × 256 × 256 = {64 * 256 * 256:,} addresses, {first} to {last}")
print(f"§11.2 100.64.7.2 inside 100.64.0.0/10: {ipaddress.ip_address('100.64.7.2') in ipaddress.ip_network('100.64.0.0/10')}")

# §11.4 how long a line lasts
print("§11.4 one question and its answer: 30 s (Linux's nf_conntrack_udp_timeout)")
print("§11.4 three questions and answers over 3 s: 120 s (nf_conntrack_udp_timeout_stream)")
print(f"§11.4 RFC 4787 REQ-5: at least 2 min = {2 * 60} s; recommended 5 min = {5 * 60} s")
print(f"§11.4 30 s is a quarter of RFC 4787's floor: 120 ÷ 4 = {120 // 4}")

# §11.5 Ira's hello on the wire, and its trip (arithmetic, not a measurement)
wire = 148 + 8 + 20
print(f"§11.5 148 + 8 + 20 = {wire} bytes on the wire")
print(f"§11.5 10,000,000 bits a second = {10_000_000 // 1000:,} bits a millisecond")
ms = wire * 8 / 10_000
print(f"§11.5 {wire} × 8 = {wire * 8:,} bits; {wire * 8:,} ÷ 10,000 = {ms:.4f} ms, about {ms:.2f} ms")
print(f"§11.5 then 200 km of glass, 1 ms: {ms:.2f} + 1 = {ms + 1:.2f} ms at the provider's gate")

# §11.8 sizes
print(f"§11.8 the question: 20 (header) + 8 (FINGERPRINT) = {20 + 8} bytes")
print(f"§11.8 the answer: 20 + 12 (XOR-MAPPED-ADDRESS) + 8 (FINGERPRINT) = {20 + 12 + 8} bytes")
print(f"§11.8 the length field: 40 - 20 = {40 - 20} = 0x{40 - 20:04x}; the question's: 28 - 20 = {28 - 20} = 0x{8:04x}")
print(f"§11.8 on the wire: 28 + 8 + 20 = {28 + 28} bytes out, 40 + 8 + 20 = {40 + 28} bytes back")


def xor_addr(ip, port, tid=TID):
    p = port ^ (MAGIC >> 16)
    a = ipaddress.ip_address(ip).packed
    mask = MAGIC.to_bytes(4, "big") + tid
    x = bytes(b ^ k for b, k in zip(a, mask))
    return p, x


# Raghav's question and answer, byte for byte, with FINGERPRINT (§11.8 shows them, §11.10 works the check)
q = bytes.fromhex("00010008") + MAGIC.to_bytes(4, "big") + TID
qcrc = zlib.crc32(q)
q_fp = qcrc ^ FP_XOR
p, x = xor_addr("198.51.100.7", 51820)
r = (bytes.fromhex("01010014") + MAGIC.to_bytes(4, "big") + TID + bytes.fromhex("00200008")
     + bytes([0, 1, p >> 8, p & 0xFF]) + x)
rcrc = zlib.crc32(r)
r_fp = rcrc ^ FP_XOR
qfull = q + bytes.fromhex("80280004") + q_fp.to_bytes(4, "big")
for i in range(0, 28, 4):
    print(f"§11.8 question bytes {i:2}-{i + 3:2}: {hx(qfull[i:i + 4])}")
full = r + bytes.fromhex("80280004") + r_fp.to_bytes(4, "big")
for i in range(0, 40, 4):
    print(f"§11.8 answer bytes {i:2}-{i + 3:2}: {hx(full[i:i + 4])}")

# §11.9 Raghav's outside address, XORed by hand, one byte at a time
port = 51820
pb = port.to_bytes(2, "big")
print(f"§11.9 port {port} = {hx(pb)}; the magic cookie's first half: 21 12")
print(f"§11.9 {pb[0]:02x} XOR 21 = {pb[0] ^ 0x21:02x}, {pb[1]:02x} XOR 12 = {pb[1] ^ 0x12:02x} -> "
      f"{pb[0] ^ 0x21:02x} {pb[1] ^ 0x12:02x}")
a = ipaddress.ip_address("198.51.100.7").packed
print(f"§11.9 198.51.100.7 = {hx(a)}")
for i, (b, k) in enumerate(zip(a, MAGIC.to_bytes(4, "big"))):
    print(f"§11.9 byte {i}: {b:02x} XOR {k:02x} = {b ^ k:02x}   ({b:08b} XOR {k:08b} = {b ^ k:08b})")
print(f"§11.9 XOR-MAPPED-ADDRESS value: 00 01 {p >> 8:02x} {p & 0xff:02x} {hx(x)}")
back = (p ^ 0x2112).to_bytes(2, "big")
print(f"§11.9 back again: {p >> 8:02x} {p & 0xff:02x} XOR 21 12 = {hx(back)}, port {p ^ 0x2112}; "
      f"{hx(x)} XOR 21 12 a4 42 = "
      f"{ipaddress.ip_address(bytes(b ^ k for b, k in zip(x, MAGIC.to_bytes(4, 'big'))))}")
# RFC 5769 §2.2
rfc_tid = bytes.fromhex("b7e7a701bc34d686fa87dfae")
p5, x5 = xor_addr("192.0.2.1", 32853, rfc_tid)
print(f"§11.9 RFC 5769 2.2: 32853 = {hx((32853).to_bytes(2, 'big'))}, XOR 21 12 = {p5 >> 8:02x} {p5 & 0xff:02x}; "
      f"192.0.2.1 = c0 00 02 01, XOR 21 12 a4 42 = {hx(x5)}")
print(f"§11.9 RFC 5769 2.2's value: 00 01 {p5 >> 8:02x} {p5 & 0xff:02x} {hx(x5)}")
p6, x6 = xor_addr("2001:db8:1234:5678:11:2233:4455:6677", 32853, rfc_tid)
print(f"§11.9 RFC 5769 2.3: the IPv6 address (16 bytes) XOR cookie and ID (4 + 12 = 16) = {hx(x6)}")

# §11.10 school division, then a CRC by long division with XOR, on a toy: message 1101, divisor 1011
print(f"§11.10 1,101 ÷ 7: 7 × {1101 // 7} = {7 * (1101 // 7):,}, remainder {1101 % 7}")
msg, div = "1101", "1011"
work = list(msg + "000")
print(f"§11.10 toy: message {msg}, divisor {div}, three zeros added: {''.join(work)}")
for i in range(len(msg)):
    if work[i] == "1":
        before = "".join(work)
        for j in range(4):
            work[i + j] = "0" if work[i + j] == div[j] else "1"
        print(f"§11.10 toy step: {before} -> XOR {div} under position {i} -> {''.join(work)}")
    else:
        print(f"§11.10 toy step: position {i} is 0, nothing to take away")
rem = "".join(work[-3:])
print(f"§11.10 toy remainder: {rem}; the message sent with it: {msg}{rem}")


def toy_rem(bits):
    w = list(bits)
    for i in range(len(w) - 3):
        if w[i] == "1":
            for j in range(4):
                w[i + j] = "0" if w[i + j] == div[j] else "1"
    return "".join(w[-3:])


print(f"§11.10 toy check at the far end: remainder of {msg}{rem} = {toy_rem(msg + rem)}")
print(f"§11.10 toy smudge: 1001{rem} (one bit flipped) leaves {toy_rem('1001' + rem)}")
print(f"§11.10 0x5354554e as letters: {bytes.fromhex('5354554e').decode()}")
print(f"§11.10 question: CRC-32 of its first 20 bytes (the header) = {qcrc:08x}; XOR 5354554e = {q_fp:08x}")
print(f"§11.10 answer: CRC-32 of its first 32 bytes = {rcrc:08x}; XOR 5354554e = {r_fp:08x}")
print(f"§11.10 (for the curious) CRC-32 of the nine bytes '123456789' = {zlib.crc32(b'123456789'):08x}")
rfc = bytes.fromhex(
    "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220"
    "002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7")
print(f"§11.10 RFC 5769 2.2 by zlib: {len(rfc)} bytes, CRC-32 {zlib.crc32(rfc):08x}, "
      f"XOR 5354554e = {zlib.crc32(rfc) ^ FP_XOR:08x} (the RFC's FINGERPRINT: c07d4c96)")

print(f"§11.12 Tanvi's card on the wire: 29 + 8 + 20 = {29 + 8 + 20} bytes")

if "--answers" in sys.argv:
    print("-- answers --")
    # 1. Ira's outside address as an XOR-MAPPED-ADDRESS value
    p, x = xor_addr("203.0.113.20", 51820)
    print(f"§11.14 1: 203.0.113.20 = {hx(ipaddress.ip_address('203.0.113.20').packed)}, XOR 21 12 a4 42 = {hx(x)}; "
          f"port 51820 XOR 0x2112 = 0x{p:04x}")
    # 2. decode a value
    v = bytes.fromhex("0001a147e112a643")
    port = int.from_bytes(v[2:4], "big") ^ 0x2112
    ip = bytes(b ^ k for b, k in zip(v[4:], MAGIC.to_bytes(4, "big")))
    print(f"§11.14 2: a1 47 XOR 21 12 = {port}; e1 12 a6 43 XOR 21 12 a4 42 = {ipaddress.ip_address(ip)}")
    # 3. the IPv6 answer's size, and how many 192.168 networks fit in the shared space
    print(f"§11.14 3: 20 + (4 + 20) + 8 = {20 + 24 + 8} bytes; (64 × 256 × 256) ÷ (256 × 256) = {64 * 256 * 256 // (256 * 256)}")
