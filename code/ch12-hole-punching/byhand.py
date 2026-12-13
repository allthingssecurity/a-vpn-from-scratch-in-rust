#!/usr/bin/env python3
"""Chapter 12, "Hole punching": every number the chapter works by hand, in the order the chapter shows them.
Python 3.9 or newer, standard library only. A second, independent calculator: pouch's Rust sends the knocks in the
lab, this script works the sizes, the times and the odds out again.
    python3 code/ch12-hole-punching/byhand.py            # the worked steps
    python3 code/ch12-hole-punching/byhand.py --answers  # and the "Your turn" answers
"""
import math
import sys

IP4, IP6, UDP = 20, 40, 8

# §12.1 the timeline: two knocks, one register line each (the times are arithmetic, as in chapter 11)
knock = 28
wire = knock + UDP + IP4
print(f"§12.1 a knock: 28 bytes (chapter 11's Binding request) + 8 + 20 = {wire} bytes on the wire")
ms = wire * 8 / 10_000_000 * 1000
print(f"§12.1 {wire} × 8 = {wire * 8} bits at 10,000,000 a second = {ms:.4f} ms; then 200 km of glass, 1 ms: "
      f"about {ms + 1:.2f} ms gate to gate")
print("§12.1 Ira knocks at 0 ms; her knock reaches the provider's gate at about 1 ms, before Raghav's has left: dropped")
print("§12.1 Raghav's box hears the meeting point 1.5 ms later and knocks at 1.5 ms; it writes its lines on the way out")
print("§12.1 it reaches Ekta's box at 1.5 + 1 = 2.5 ms, where Ira's line is 2.5 ms old: let in")
print(f"§12.1 Ira's knock 2 at 200 ms: Raghav's line is {200 - 1.5} ms old, far inside its 30 s: let in")

# §12.2 how long the door stays open
print("§12.2 a line that saw one letter out and nothing back: 30 s (chapter 11's measurement)")
print("§12.2 a line that saw a conversation: 120 s")
print(f"§12.2 fifteen knocks, 200 ms apart: the last at 14 × 200 = {14 * 200} ms; listen 1,000 ms more: "
      f"{14 * 200 + 1000} ms in all")
print(f"§12.2 a knock lost in every 15 still leaves {15 - 1} of 15")

# §12.3 the meeting point's two lines of text
ask = "meet Ira 203.0.113.20:51820 Raghav"
ans = "peer Raghav 198.51.100.7:51820"
print(f"§12.3 '{ask}' = {len(ask)} bytes")
print(f"§12.3 '{ans}' = {len(ans)} bytes")
print(f"§12.3 Raghav's: 'meet Raghav 198.51.100.7:51820 Ira' = {len('meet Raghav 198.51.100.7:51820 Ira')} bytes; "
      f"'peer Ira 203.0.113.20:51820' = {len('peer Ira 203.0.113.20:51820')} bytes")

# §12.4 the knock and its answer
print(f"§12.4 the answer: 40 bytes (20 + 12 + 8) + 8 + 20 = {40 + UDP + IP4} bytes on the wire")

# §12.5 letter 1 through the punched hole (arithmetic, as chapter 11's trip)
l1 = 148 + UDP + IP4
t = l1 * 8 / 10_000_000 * 1000
print(f"§12.5 letter 1: 148 + 8 + 20 = {l1} bytes; {l1} × 8 = {l1 * 8} bits at 10 Mbit/s = {t:.4f} ms, "
      f"about {t:.2f} ms at Ekta's box")
print(f"§12.5 then 200 km of glass, 1 ms: {t:.2f} + 1 = {t + 1:.2f} ms at the provider's gate")
print(f"§12.5 the empty letter: 32 + 8 + 20 = {32 + UDP + IP4} bytes; a ping: 84 sealed as 128, + 28 = {128 + 28}")

# §12.6 keeping the door open
last = 9   # chapter 7's wave passed about 9 s into the quiet (results/raw/ch12-door-none.txt)
print(f"§12.6 no keepalive: at 30 s the line is 30 − {last} = {30 - last} s past its last letter: "
      f"120 − {30 - last} = {120 - (30 - last)} s left")
print("§12.6 then 30 fewer at each check: " + ", ".join(str(120 - (t - last)) for t in (60, 90, 120))
      + f"; gone at about {120 + last} s")
print(f"§12.6 without the wave, turned away at the provider's gate: Ira's first knock, letter 1 and three pings: "
      f"56 + 176 + 3 × 156 = {56 + 176 + 3 * 156} bytes in 5 letters")
print(f"§12.6 25 s against the 30 s line: {30 - 25} s to spare; against 120 s: 120 ÷ 25 = {120 / 25:.1f} waves")
print(f"§12.6 a wave every 25 s: the line never falls below 120 − 25 = {120 - 25} s")
print("§12.6 the checks read 119, 114, 109, 114: " + ", ".join(f"120 − {120 - v} = {v}" for v in (119, 114, 109, 114))
      + " (1, 6, 11 and 6 s after a wave)")

empty = 32 + UDP + IP4
day = 24 * 60 * 60
print(f"§12.6 a day: 24 × 60 × 60 = {day:,} s")
print(f"§12.6 every 25 s: {day:,} ÷ 25 = {day // 25:,} empty letters × {empty} bytes = {day // 25 * empty:,} bytes "
      f"a day, about {day // 25 * empty / 1e6:.1f} MB")

# §12.8 Raghav's quick fixes
print(f"§12.8 one knock each, 35 s apart: Raghav's line is 35 s old, its life is 30 s: {35 - 30} s too late")
print(f"§12.8 every 1 s: {day:,} empty letters × {empty} bytes = {day * empty:,} bytes a day, "
      f"about {day * empty / 1e6:.1f} MB")
print(f"§12.8 a 30-day month: 30 × {day * empty:,} = {30 * day * empty:,} bytes, about {30 * day * empty / 1e6:.0f} MB")
print(f"§12.8 every 1 s against every 25 s: {day:,} ÷ {day // 25:,} = {day // (day // 25)} times the letters")

# §12.9 the strict gate, and the guessing trick (the book does not build it)
print(f"§12.9 the strict run: 15 knocks turned away at each gate, 15 × {wire} = {15 * wire} bytes")
print("§12.9 the toy gate: 8 ports, 2 opened: one knock hits 2 in 8 = 1 in 4, misses 3 in 4")
print(f"§12.9 two knocks both miss: 3/4 × 3/4 = 9/16; at least one hits: 7/16 = {7 / 16:.1%}")
print(f"§12.9 three knocks all miss: 9/16 × 3/4 = 27/64; at least one hits: 37/64 = {37 / 64:.1%}")
ports = 65_536
print(f"§12.9 ports on one outside address: 2^16 = {ports:,}")
opened = 256
print(f"§12.9 one strict side opens {opened} lines: a random knock hits one with chance {opened} in {ports:,} = 1 in "
      f"{ports // opened}; misses 255 in 256")
for n in (174, 256, 1024, 2048):
    miss = (1 - opened / ports) ** n
    print(f"§12.9 {n} knocks: all miss with chance (255/256)^{n} = {miss:.4f}; at least one hits: 1 − {miss:.4f} = "
          f"{1 - miss:.2%}; at 100 knocks a second, {n / 100:.1f} s")
first = next(n for n in range(1, 1000) if 1 - (1 - opened / ports) ** n > 0.5)
print(f"§12.9 the article's 174 is its count for an even chance; the first count past one half is {first} knocks: "
      f"{1 - (1 - opened / ports) ** first:.2%} ({first - 1}: {1 - (1 - opened / ports) ** (first - 1):.2%})")
print("§12.9 two strict sides: a knock from each side makes a pair, and a pair works with chance")
print(f"§12.9   1 in {ports:,} × {ports:,} = 2^32 = {2**32:,}")
p23 = 1.0
for i in range(23):
    p23 *= (365 - i) / 365
print(f"§12.9 the birthday puzzle: 23 children make 23 × 22 ÷ 2 = {23 * 22 // 2} pairs; two share a birthday: "
      f"{1 - p23:.1%}")
for p, name in ((0.5, "2"), (0.999, "1,000")):
    ln = math.log(1 / (1 - p))
    n = math.sqrt(2**32 * ln)
    print(f"§12.9 for {p:.1%}: ln {name} = {ln:.2f}; n × n = {ln:.2f} × 2^32 = {n * n:,.0f}, n = {n:,.0f} knocks each; "
          f"at 100 a second, {n / 100 / 60:.1f} minutes")

# §12.10 IPv6
print(f"§12.10 a knock over IPv6: 28 + 8 + 40 = {28 + UDP + IP6} bytes; three of them: {3 * (28 + UDP + IP6)} bytes")
print(f"§12.10 letter 1 over IPv6: 148 + 8 + 40 = {148 + UDP + IP6} bytes; the empty letter: {32 + UDP + IP6}")
print("§12.10 APNIC's IPv6 capability, read 2026-12-11: Jio (AS55836) 96.08%, Airtel mobile (AS45609) 87.65%, "
      "India 79.18%")

if "--answers" in sys.argv:
    print("-- answers --")
    print(f"1. the empty letter over IPv6: 32 + 8 + 40 = {32 + UDP + IP6} bytes; every 25 s for a day: "
          f"{day // 25:,} × {32 + UDP + IP6} = {day // 25 * (32 + UDP + IP6):,} bytes")
    print(f"2. every 10 s: {day:,} ÷ 10 = {day // 10:,} letters × {empty} = {day // 10 * empty:,} bytes a day; "
          f"10 s is under the 30 s line, so the door stays open, at {(day // 10) / (day // 25):.1f} times the cost")
    miss = (1 - opened / ports) ** 512
    print(f"3. 512 knocks at 256 open lines: 1 - (255/256)^512 = {1 - miss:.1%}; at 100 a second, "
          f"{512 / 100:.2f} s")
