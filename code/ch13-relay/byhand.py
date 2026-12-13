#!/usr/bin/env python3
"""Chapter 13, "Tanvi's relay": every number the chapter works by hand, in the order the chapter shows them.
Python 3.9 or newer, standard library only. A second, independent calculator: pouch's Rust frames the letters and
runs the relay in the lab; this script works the sizes, the small clock and the measured ratios out again.
    python3 code/ch13-relay/byhand.py            # the worked steps
    python3 code/ch13-relay/byhand.py --answers  # and the "Your turn" answers
"""
import sys

IP4, UDP, TCP_TS = 20, 8, 32   # TCP's header with the timestamp option Linux adds: 20 + 12
PREFIX, KIND, KEY = 2, 1, 32


def frame(letter):
    body = KIND + KEY + letter
    return body, PREFIX + body


# §13.2 a stream of bytes: the frame, worked by hand
print("§13.2 two frames run together: 00 04 06 61 62 63 | 00 01 04")
print("§13.2 read 2 bytes: 00 04 = 0 × 256 + 4 = 4; read 4 more: type 06, then 'abc' (61 62 63)")
print("§13.2 read 2 bytes: 00 01 = 1; read 1 more: type 04, nothing after it")
for name, letter in (("letter 1", 148), ("letter 2", 92), ("the empty letter", 32), ("a ping", 128)):
    body, total = frame(letter)
    print(f"§13.2 {name}: 1 + 32 + {letter} = {body} = 0x{body:04x}, bytes {body >> 8:02x} {body & 255:02x}; "
          f"with the 2-byte length, {total} bytes")
    if letter == 148:
        print(f"§13.2 181 in hex is b5: b is 11, and 11 × 16 + 5 = {11 * 16 + 5}; the frame starts 00 b5 06")
print(f"§13.2 a letter gains 2 + 1 + 32 = {PREFIX + KIND + KEY} bytes in its frame")
body, total = frame(148)

# §13.3 the key check on dadaji's 17-hour clock (chapter 5's clock, common number 3)
p, g = 17, 3
r, t = 11, 4
R, T = pow(g, r, p), pow(g, t, p)
print(f"§13.3 Raghav's count 11: he posted 3^11 = {R} on the 17-hour clock (chapter 5)")
print(f"§13.3 Tanvi's count 4: 3, 9, 10, 13: she posts 3^4 = 81 = 4 × 17 + 13 = {T}")
print(f"§13.3 Tanvi: four steps from Raghav's 7: 7, 7 × 7 = 49 = 15, 15 × 7 = 105 = 3, 3 × 7 = 21 = "
      f"{pow(R, t, p)}; so 7^4 = {pow(R, t, p)}")
print(f"§13.3 Raghav: eleven steps from Tanvi's {T}: "
      f"{', '.join(str(pow(T, k, p)) for k in range(1, r + 1))}; so 13^11 = {pow(T, r, p)}")
assert pow(T, r, p) == pow(R, t, p)
print(f"§13.3 both reach {pow(R, t, p)}; Manav knows 3, 17, {R} and {T}, but not 11 or 4")
print(f"§13.3 the frames of the check: I_AM 2 + 1 + 32 = 35, CHALLENGE 35, PROOF 35, WELCOME 2 + 1 = 3: "
      f"{35 * 3 + 3} bytes before the first letter")

# §13.5 letter 1 through the relay, hop by hop (arithmetic, as in chapters 11 and 12)
seg = total + TCP_TS + IP4
t = seg * 8 / 10_000_000 * 1000
print(f"§13.5 letter 1 in its frame, in one TCP segment: {total} + 32 + 20 = {seg} bytes; {seg} × 8 = {seg * 8} bits "
      f"at 10 Mbit/s = {t:.4f} ms, about {t:.2f} ms at Ekta's box")
print(f"§13.5 then about 200 km of cable to Mumbai (chapter 1: 200 km a millisecond), 1 ms: {t:.2f} + 1 = {t + 1:.2f} ms at Tanvi's relay")
print(f"§13.5 and 1 ms back to Nashik: {t + 1:.2f} + 1 = {t + 2:.2f} ms at the provider's gate, Ganpat kaka's and "
      f"Raghav's box")
print(f"§13.5 straight, as in chapter 12: 0.14 + 1 = 1.14 ms; through Tanvi: {t + 2:.2f} ms, {t + 2 - 1.14:.2f} ms more")

print(f"§13.5 a TCP line that saw a conversation: 432,000 s in Linux's register; 432,000 ÷ 86,400 = {432000 // 86400} days, "
      f"against UDP's 120 s")
# §13.6 the relay's own counts, from the run
print("§13.6 Tanvi saw 183 = 148 + 35, 127 = 92 + 35, 67 = 32 + 35, 163 = 128 + 35 bytes")

# §13.8 measured: direct against relayed, ordinary gates, the lab VM (results/raw/ch13-measure.txt)
d_rtt, r_rtt = 0.193, 0.403
print(f"§13.8 ping, average of 20: direct {d_rtt:.3f} ms, relayed {r_rtt:.3f} ms: {r_rtt:.3f} − {d_rtt:.3f} = "
      f"{r_rtt - d_rtt:.3f} ms more")
d = sorted([1662, 1630, 1614])
rl = sorted([826, 792, 856])
print(f"§13.8 iperf3, three runs in order: direct {d}, median (the middle one) {d[1]}; relayed {rl}, median {rl[1]}")
print(f"§13.8 {rl[1]} ÷ {d[1]} = {rl[1] / d[1]:.2f}: about half")
print(f"§13.8 spread: direct {d[2]} − {d[0]} = {d[2] - d[0]}; relayed {rl[2]} − {rl[0]} = {rl[2] - rl[0]} Mbit/s")
mb = sum(rl) * 5 / 8
print(f"§13.8 Tanvi's share: ({' + '.join(map(str, rl))}) Mbit/s × 5 s ÷ 8 = {mb:,.0f} MB, about {mb / 1000:.1f} GB "
      f"in 15 s")
print(f"§13.8 across the internet, arithmetic: 10 + 10 − 12 = {10 + 10 - 12} ms more each way")
print(f"§13.8 a full letter by UDP on the wire: 1,452 + 8 + 20 = {1452 + UDP + IP4:,} bytes")

# §13.9 TCP inside TCP: how often a letter is lost at 1%, and the Mathis estimate (For the curious)
per_s = 5_000_000 / 8 / 1452
print(f"§13.9 at 5 Mbit/s: 5,000,000 ÷ 8 ÷ 1,452 = {per_s:.0f} full letters a second; 1% of them = "
      f"{per_s / 100:.1f}, about {round(per_s / 100)} lost a second")
print(f"§13.9 measured at 1% loss: direct 5 and 5 Mbit/s, relayed 14 and 15: {14 / 5:.1f} to {15 / 5:.1f} times as much")
print("§13.9 two more runs at 1% loss (ch13-meltdown-2.txt): direct 6 and 5, relayed 11 and 12; direct 6 and 5, relayed 12 and 9")
print(f"§13.9 across the three runs: direct 5 to 6 Mbit/s, relayed 9 to 15: 9 ÷ 6 = {9 / 6:.1f}, 15 ÷ 5 = {15 / 5:.1f} times as much")
mathis = 1380 * 8 / 0.020 * 1.22 / 0.01 ** 0.5 / 1e6
print(f"§13.9 Mathis: √0.01 = {0.01 ** 0.5:.1f}; 1,380 × 8 ÷ 0.020 × 1.22 ÷ 0.1 = {mathis:.1f} Mbit/s")

# §13.10 Raghav's quick fix: everything through Tanvi, counted
month = 2_000_000_000
print(f"§13.10 2 GB of the family's letters a month through the relay: Tanvi receives 2 GB and sends 2 GB, "
      f"{2 * month / 1e9:.0f} GB on her line")
print(f"§13.10 against a plan with 1 GB of outgoing traffic a month: {month / 1e9:.0f} GB ÷ 1 GB = "
      f"{month / 1e9:.0f} times over")

# §13.12 the wall: keys typed by hand
print("§13.12 Ira's laptop, the press's PC, Sudha's phone, Kusum's PC, Revati's laptop: 5 devices")
print(f"§13.12 each file lists the 4 others: 5 × 4 = {5 * 4} keys typed by hand")
print(f"§13.12 one more device: 6 × 5 = {6 * 5}, so {6 * 5 - 5 * 4} more entries, in 6 files")

if "--answers" in sys.argv:
    print("-- answers --")
    body, total = frame(1452)
    print(f"1. a full letter, 1,420 + 32 = 1,452 bytes: 1 + 32 + 1,452 = {body} = 0x{body:04x}, bytes "
          f"{body >> 8:02x} {body & 255:02x}; {total} bytes with the length")
    print(f"2. 00 b5 = 0 × 256 + b5, and b5 = 11 × 16 + 5 = 181; 181 − 1 − 32 = {181 - 33}: letter 1")
    print(f"3. the empty letter every 25 s through the relay: 32 + 35 = 67 bytes a frame; 86,400 ÷ 25 = "
          f"{86400 // 25:,} a day, {86400 // 25 * 67:,} bytes in, the same out: {2 * 86400 // 25 * 67:,} bytes "
          f"on Tanvi's line")
