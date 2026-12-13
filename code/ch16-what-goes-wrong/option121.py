#!/usr/bin/env python3
"""Option 121 in the first DHCP offer of a capture: its bytes, then each
route read back (RFC 3442: a prefix length, only the address bytes that
length needs, then the router's 4 bytes). Standard library only.
    python3 option121.py CAPTURE.pcap
"""
import struct
import sys


def frames(pcap):
    if pcap[:4] != b"\xd4\xc3\xb2\xa1":
        sys.exit("option121.py: not a little-endian pcap file")
    at = 24
    while at + 16 <= len(pcap):
        n = struct.unpack("<I", pcap[at + 8:at + 12])[0]
        yield pcap[at + 16:at + 16 + n]
        at += 16 + n


def options(f):
    """The DHCP options of a frame from port 67, or None."""
    if len(f) < 42 or f[12:14] != b"\x08\x00" or f[23] != 17:
        return None
    ip = 14 + (f[14] & 15) * 4
    if struct.unpack(">H", f[ip:ip + 2])[0] != 67:
        return None
    bootp = f[ip + 8:]
    if bootp[236:240] != b"\x63\x82\x53\x63":  # the magic cookie
        return None
    out, at = {}, 240
    while at < len(bootp) and bootp[at] != 255:
        if bootp[at] == 0:
            at += 1
            continue
        out[bootp[at]] = bootp[at + 2:at + 2 + bootp[at + 1]]
        at += 2 + bootp[at + 1]
    return out


def main():
    for f in frames(open(sys.argv[1], "rb").read()):
        o = options(f)
        if o is None or 121 not in o:
            continue
        v = o[121]
        print("option 121, %d bytes: %s" % (len(v), " ".join("%02x" % b for b in v)))
        at = 0
        while at < len(v):
            bits = v[at]
            need = (bits + 7) // 8
            net = list(v[at + 1:at + 1 + need]) + [0] * (4 - need)
            gw = v[at + 1 + need:at + 5 + need]
            print("  %d-bit prefix, %d address byte(s): %s/%d via %s" % (
                bits, need, ".".join(map(str, net)), bits, ".".join(map(str, gw))))
            at += 5 + need
        return
    print("no offer with option 121 in this capture")


main()
