#!/usr/bin/env python3
"""Chapter 14, "The family mesh": every number the chapter works by hand, in the order the chapter shows them.
Python 3.9 or newer, standard library only. A second, independent calculator: pouch's Rust keeps the register and
builds the mesh in the lab; this script works the sizes, the counts and the trip's times out again.
    python3 code/ch14-mesh/byhand.py            # the worked steps
    python3 code/ch14-mesh/byhand.py --answers  # and the "Your turn" answers
"""
import base64
import sys

KEY, TOKEN, IP4ADDR, PORT, TAG16, MAC32 = 32, 16, 4, 2, 16, 32
PREFIX, KIND = 2, 1


def b64_chars(n):
    """base64 writes every 3 bytes as 4 characters; a last group of 1 or 2 bytes still takes 4."""
    groups, left = divmod(n, 3)
    return groups, left, (groups + (1 if left else 0)) * 4


# §14.1 Raghav's list from chapter 13, for six devices
devices = ["press-pc", "ira-laptop", "kusum-pc", "revati-laptop", "sudha-phone", "raghav-laptop"]
n = len(devices)
print(f"§14.1 typed by hand, everyone to everyone: {n} devices × {n - 1} others = {n * (n - 1)} keys and addresses")

# §14.2 the invitation
inv = IP4ADDR + PORT + KEY + KEY + TOKEN
g, left, chars = b64_chars(inv)
print(f"§14.2 an invitation: {IP4ADDR} + {PORT} + {KEY} + {KEY} + {TOKEN} = {inv} bytes")
print(f"§14.2 in base64: {inv} bytes make {g} groups of 3 ({g * 3} bytes) with {left} left over, which take a group "
      f"of 4 too: {g + 1} groups of 4 characters = {chars} characters")
# the invitation Raghav made for Sudha on the Mac (results/raw/ch14-mac-join.txt)
sudha_inv = ("fwAAAR4ZUCFmHCR0s0eh+qd4ILI+3auCSyHtzMVcfM5kQwrU2GhnhqkH3dtQkSXtbzEPsME09WLydpl0B8WHMjjVNnt6ToYigfJOJFN1"
             "QieGYoC5iLU=")
raw = base64.b64decode(sudha_inv)
head = raw[:6]
ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
for grp in (sudha_inv[0:4], sudha_inv[4:8]):
    nums = [ALPHA.index(ch) for ch in grp]
    bits = "".join(f"{n:06b}" for n in nums)
    by = [bits[i:i + 8] for i in (0, 8, 16)]
    print(f"§14.2 {'  '.join(grp)} = {' '.join(map(str, nums))} = {' '.join(f'{n:06b}' for n in nums)}; "
          f"by 8: {' '.join(by)} = {' '.join(f'{int(b, 2):02x}' for b in by)}")
print(f"§14.2 {sudha_inv[:8]} = {' '.join(f'{b:02x}' for b in head)}: 7f = 7 × 16 + 15 = {0x7f}, "
      f"so {'.'.join(str(b) for b in head[:4])}; 1e = {0x1e}, 19 = {0x19}, "
      f"port 30 × 256 + 25 = {head[4] * 256 + head[5]}")
print(f"§14.2 {sudha_inv[-4:]} = the token's last 2 bytes ({raw[-2]:02x} {raw[-1]:02x}) and one =; "
      f"{len(sudha_inv)} characters, {len(raw)} bytes")
taken = [1, 2, 3, 4]
print(f"§14.2 addresses taken: 10.9.0.{', 10.9.0.'.join(map(str, taken))}; the next free one: 10.9.0.{max(taken) + 1}")

# §14.3 the sealed talk
hello, fresh = PREFIX + KIND + KEY + 32, PREFIX + KIND + 32
print(f"§14.3 HELLO: {PREFIX} + {KIND} + {KEY} + 32 = {hello} bytes; FRESH: {PREFIX} + {KIND} + 32 = {fresh} bytes")
req = len("pull 0 0")
print(f"§14.3 'pull 0 0' is {req} bytes; sealed, {req} + {TAG16} = {req + TAG16}; "
      f"in its frame, {PREFIX} + {KIND} + {req + TAG16} = {PREFIX + KIND + req + TAG16} bytes")

# §14.4 the admin's approval tags
name, owner = "sudha-phone", "sudha"
fed = len(name) + 1 + len(owner) + 1 + IP4ADDR + KEY
print(f"§14.4 what a tag covers for {name}: {len(name)} + 1 + {len(owner)} + 1 + {IP4ADDR} + {KEY} = {fed} bytes, "
      f"into a {MAC32}-byte tag")
total = 0
for k, d in enumerate(devices[1:], start=1):
    made = 2 * k
    total += made
    print(f"§14.4 approving {d}: {k} trusted before it, 2 × {k} = {made} tags")
print(f"§14.4 in all: 2 + 4 + 6 + 8 + 10 = {total} = {n} × {n - 1}")

# §14.5 the rules
pairs = n * (n - 1) // 2
told = 10
print(f"§14.5 pairs among {n} devices: {n} × {n - 1} = {n * (n - 1)}, each pair counted from both ends, "
      f"so {n * (n - 1)} ÷ 2 = {pairs}; the rules leave {told}; {pairs - told} pairs are never even told about each other")
print(f"§14.5 Sudha's phone is told about 1 of the {n - 1} others")

# §14.6 knocking, IPv6 first
cands, knocks = 2, 15
print(f"§14.6 the press knocks at Sudha's phone: {cands} × {knocks} = {cands * knocks} knocks, "
      f"{cands * knocks} × 28 = {cands * knocks * 28} bytes of STUN")
print(f"§14.6 a knock on the wire: 28 + 8 + 20 = {28 + 8 + 20} bytes over IPv4, 28 + 8 + 40 = {28 + 8 + 40} over IPv6")

# §14.7 the table, and Sudha's photos
rows = [3, 1, 2, 2, 2]   # the table: IPv6 in the society, IPv6 to Sudha, IPv4, relayed, no way
print("§14.7 the table's rows: " + " + ".join(map(str, rows)) + f" = {sum(rows)} pairs")
ways = {"IPv6": 4, "IPv4": 2, "relayed": 2, "no way": 2}
print("§14.7 the ten pairs (figure 14.2): " + " + ".join(f"{v} {k}" for k, v in ways.items()) +
      f" = {sum(ways.values())}")
photos = [3145728, 2621440, 2097152]
s = sum(photos)
print(f"§14.7 the photos: 3 + 2.5 + 2 = {s / 1048576} MiB = 3,145,728 + 2,621,440 + 2,097,152 = {s:,} bytes")
mss = 1420 - 20 - 32
print(f"§14.7 photo per letter: 1,420 - 20 - 32 = {mss:,} bytes; {s:,} ÷ {mss:,} = {s / mss:,.2f}, "
      f"so {-(-s // mss):,} letters")
wire6 = 1420 + 32 + 8 + 40
print(f"§14.7 a full letter over IPv6: 1,420 + 32 + 8 + 40 = {wire6:,} bytes")
bits = wire6 * 8
up_ms = bits / 20_000_000 * 1000
home_ms = bits / 100_000_000 * 1000
print(f"§14.7 0 ms the phone; {wire6:,} × 8 = {bits:,} bits; {bits:,} ÷ 20,000,000 = {bits / 20_000_000} s, "
      f"{up_ms:.2f} ms to send at 20 Mbit/s")
print(f"§14.7 then 2 ms of glass across Nashik: {up_ms:.2f} + 2 = {up_ms + 2:.2f} ms at Ganpat kaka's IPv6 wall")
print(f"§14.7 {bits:,} ÷ 100,000,000 = {home_ms:.2f} ms on the home line: "
      f"{up_ms + 2:.2f} + {home_ms:.2f} = {up_ms + 2 + home_ms:.2f} ms at the press's PC")

# §14.11 what Tanvi's server keeps
print(f"§14.11 per member: a name, an owner, an address, a {KEY}-byte key, its candidates, online or not; "
      f"for {n} members, {n} lines and {n * (n - 1)} tags")

if "--answers" in sys.argv:
    print("-- answers --")
    inv6 = 16 + PORT + KEY + KEY + TOKEN
    g, left, chars = b64_chars(inv6)
    print(f"§14.13 1. with an IPv6 address: 16 + 2 + 32 + 32 + 16 = {inv6} bytes = {g} × 3 + {left}: "
          f"{g + 1} groups, {chars} characters")
    print(f"§14.13 2. a seventh device: 2 × 6 = 12 new tags; in all 7 × 6 = {7 * 6}")
    per_day = 86400 // 25
    each = 32 + 8 + 20
    print(f"§14.13 3. 86,400 ÷ 25 = {per_day:,} empty letters a day per peer, × {each} bytes × 4 peers = "
          f"{per_day * each * 4:,} bytes")
