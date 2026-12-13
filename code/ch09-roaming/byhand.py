"""Chapter 9, by hand: every number the chapter works with a pencil.

Python 3.9 or newer, standard library only. One line per step, labelled
with its section, in the order the chapter shows them. The answers to
"Your turn" come only with --answers, after the line "-- answers --".
    python3 code/ch09-roaming/byhand.py [--answers]
"""
import ipaddress
import sys


def bits(ip):
    return ".".join(format(int(b), "08b") for b in ip.split("."))


def lookup(table, ip):
    """Longest prefix match: of the prefixes that hold ip, the longest."""
    a = ipaddress.ip_address(ip)
    best = None
    for prefix, who in table:
        net = ipaddress.ip_network(prefix)
        if a.version == net.version and a in net:
            # >= : of two equal prefixes, the one listed later owns it (as wg does)
            if best is None or net.prefixlen >= best[0].prefixlen:
                best = (net, who)
    return (str(best[0]), best[1]) if best else ("none", "nobody")


def main():
    # the opening: chapter 8's run, and where its pings were lost
    print("§9 opening, chapter 8: 60 replies sealed, 30 got: 60 - 30 = %d lost on the way back" % (60 - 30))
    print("§9 opening, chapter 8's pause: 25.2 - 10.6 = %.1f s" % (25.2 - 10.6))
    # 9.2 roaming
    print("§9.2 60 pings, one every 0.5 s: 60 × 0.5 = %.0f s" % (60 * 0.5))

    # 9.4 cryptokey routing: the table, worked by hand
    print("§9.4 /24 = the first 3 numbers (3 × 8 = %d bits); /32 = all 4 (4 × 8 = %d)" % (3 * 8, 4 * 8))
    two = [("10.9.0.0/24", "Raghav"), ("10.9.0.3/32", "Manav")]
    for ip in ("10.9.0.2", "10.9.0.3", "198.51.100.80"):
        p, who = lookup(two, ip)
        print("§9.4 out to %s: longest prefix %s, peer %s" % (ip, p, who))
    print("§9.4 the last number of 10.9.0.2 = %s" % bits("10.9.0.2")[-8:])
    print("§9.4 the last number of 10.9.0.3 = %s" % bits("10.9.0.3")[-8:])
    for ip in ("10.9.0.2", "10.9.0.3"):
        p, who = lookup(two, ip)
        print("§9.5 in from Manav, inside source %s: owner %s, %s"
              % (ip, who, "kept" if who == "Manav" else "dropped"))

    # 9.6 all traffic: /0, and the two /1 halves
    n0 = ipaddress.ip_network("0.0.0.0/0").num_addresses
    lo = ipaddress.ip_network("0.0.0.0/1")
    hi = ipaddress.ip_network("128.0.0.0/1")
    print("§9.6 0.0.0.0/0 holds 2^32 = {:,} addresses".format(n0))
    print("§9.6 the loop: 1,415,511 letters in 5 s: 1415511 / 5 = {:,} a second".format(1415511 // 5))
    print("§9.6 0.0.0.0/1 is {} to {}, 2^31 = {:,}".format(
        lo[0], lo[-1], lo.num_addresses))
    print("§9.6 128.0.0.0/1 is {} to {}, 2^31 = {:,}".format(
        hi[0], hi[-1], hi.num_addresses))
    print("§9.6 together: {:,} + {:,} = {:,}".format(
        lo.num_addresses, hi.num_addresses,
        lo.num_addresses + hi.num_addresses))
    t = [("0.0.0.0/0", "the Wi-Fi's router"), ("0.0.0.0/1", "the tunnel"),
         ("128.0.0.0/1", "the tunnel"), ("198.51.100.2/32", "the Wi-Fi's router")]
    for ip in ("198.51.100.80", "198.51.100.2"):
        p, who = lookup(t, ip)
        print("§9.6 the Mac's rule book, %s: %s, %s" % (ip, p, who))

    # 9.8 the MTU
    print("§9.8 the wrapping over IPv6: 16 + 16 + 8 + 40 = %d" % (16 + 16 + 8 + 40))
    print("§9.8 1500 - 80 = %d" % (1500 - 80))
    print("§9.8 the wrapping over IPv4: 16 + 16 + 8 + 20 = %d; 1500 - 60 = %d"
          % (16 + 16 + 8 + 20, 1500 - 60))
    print("§9.8 a 1440 packet over IPv6: 1440 + 80 = %d" % (1440 + 80))
    up = (1420 + 15) // 16 * 16
    print("§9.8 1420 padded to 16 is %d, more than 1420, so it stays %d"
          % (up, min(up, 1420)))
    print("§9.8 ping -s 1472: 1472 + 8 + 20 = %d" % (1472 + 8 + 20))
    print("§9.8 ping -s 1392: 1392 + 8 + 20 = %d" % (1392 + 8 + 20))
    print("§9.8 the letter: 1420 + 32 = %d" % (1420 + 32))
    print("§9.8 on an IPv4 cable: 1452 + 8 + 20 = %d" % (1452 + 8 + 20))
    print("§9.8 on an IPv6 cable: 1452 + 8 + 40 = %d" % (1452 + 8 + 40))

    # 9.10 the quick fixes
    print("§9.10 letters back to Manav: 19 + 20 = %d" % (19 + 20))
    quick = [("0.0.0.0/0", "Raghav"), ("0.0.0.0/0", "Manav")]
    for ip in ("10.9.0.2", "10.9.0.3"):
        p, who = lookup(quick, ip)
        print("§9.10 quick fix, %s: longest prefix %s, peer %s (listed later)" % (ip, p, who))

    # 9.11 the wall
    print("§9.11 10 s: pouch 799 Mbit/s, the kernel 4523 Mbit/s: 4523 / 799 = %.2f"
          % (4523 / 799))

    if "--answers" in sys.argv:
        print("-- answers --")
        fam = [("10.9.0.0/24", "Raghav"), ("10.9.0.3/32", "Manav"),
               ("10.9.0.4/32", "the phone")]
        for ip in ("10.9.0.4", "10.9.0.5", "10.9.1.4"):
            p, who = lookup(fam, ip)
            print("your turn 1: %s: %s, %s" % (ip, p, who))
        print("your turn 2: ping -s N fills 1420: N = 1420 - 20 - 8 = %d"
              % (1420 - 20 - 8))
        print("your turn 3: 10.9.0.0/25 is 10.9.0.0 to 10.9.0.127, %d "
              "addresses" % ipaddress.ip_network("10.9.0.0/25").num_addresses)


if __name__ == "__main__":
    main()
