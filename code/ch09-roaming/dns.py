"""Chapter 9: a tiny name server for the lab, standard library only.

It answers "which address is NAME?" (an A question) for the few names in
its table, and prints one line per question, with who asked:
    python3 dns.py ADDRESS WHOSE [SECONDS]
    python3 dns.py 192.0.2.254 Ekta 20     # the station Wi-Fi's resolver
    python3 dns.py 10.9.0.2 Raghav 20      # the one at the press
It stops after SECONDS (default 30). Learning code, for the book's lab.
"""
import socket
import sys
import time

NAMES = {"proofs.press.example": "10.9.0.2"}


def name_of(q, at):
    """The name in a question, from byte `at`: length-prefixed labels."""
    labels = []
    while q[at]:
        n = q[at]
        labels.append(q[at + 1:at + 1 + n].decode("ascii", "replace"))
        at += 1 + n
    return ".".join(labels), at + 1


def answer(q):
    name, end = name_of(q, 12)
    qtype = int.from_bytes(q[end:end + 2], "big")
    ip = NAMES.get(name.lower()) if qtype == 1 else None
    # the header: same id, "a reply", one question, 0 or 1 answers,
    # and "no such name" (3) when we have nothing
    flags = 0x8180 if ip else 0x8183
    head = q[:2] + flags.to_bytes(2, "big") + b"\x00\x01"
    head += (b"\x00\x01" if ip else b"\x00\x00") + b"\x00\x00\x00\x00"
    out = head + q[12:end + 4]
    if ip:
        # a pointer to the name at byte 12, type A, class IN, 60 s, 4 bytes
        out += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
        out += socket.inet_aton(ip)
    return name, qtype, ip, out


def main():
    addr, whose = sys.argv[1], sys.argv[2]
    secs = float(sys.argv[3]) if len(sys.argv) > 3 else 30.0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 53))
    end = time.time() + secs
    while time.time() < end:
        s.settimeout(max(0.01, end - time.time()))
        try:
            q, frm = s.recvfrom(512)
        except socket.timeout:
            break
        try:
            name, qtype, ip, out = answer(q)
        except (IndexError, ValueError):
            continue
        s.sendto(out, frm)
        kind = {1: "A", 28: "AAAA"}.get(qtype, str(qtype))
        print("%s's resolver got: %s? %s from %s:%d; answered %s"
              % (whose, kind, name, frm[0], frm[1], ip or "no such name"),
              flush=True)


if __name__ == "__main__":
    main()
