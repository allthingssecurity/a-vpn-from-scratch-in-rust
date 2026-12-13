#!/usr/bin/env python3
"""Chapter 15, "A lock for 2040": every number the chapter works by hand,
worked again by a second, independent calculator. Python 3.9 or newer,
standard library only. One line per step, in the chapter's order.
    python3 code/ch15-post-quantum/byhand.py [--answers]
"""
import sys

CLOCK = 17


def on_clock(n):
    return n % CLOCK


def p(section, text):
    print("%s %s" % (section, text))


def round_clock(n):
    """The steps written out: 33 - 17 = 16, or -42 + 3 × 17 = -42 + 51 = 9."""
    if 0 <= n < CLOCK:
        return ""
    if n >= CLOCK:
        k = n // CLOCK
        return ", %d - %d = %d" % (n, k * CLOCK, n - k * CLOCK)
    k = (-n + CLOCK - 1) // CLOCK
    if k == 1:
        return ", %d + 17 = %d" % (n, n + CLOCK)
    return ", %d + %d × 17 = %d + %d = %d" % (n, k, n, k * CLOCK, n + k * CLOCK)


# 15.1 Record now, decrypt later: how long the family's letters must last.
p("§15.1", "a wedding photo kept from 2026 to 2066: 2066 - 2026 = 40 years")
p("§15.1", "NIST IR 8547: X25519's kind deprecated after 2030, disallowed after 2035; 2035 - 2026 = 9 years")

# 15.2 What Manav opens: the letters of one record run.
p("§15.2", "sealed letters: 3 notes + 29 pings + 29 answers + 30 empty letters = 3 + 58 + 30 = %d" % (3 + 58 + 30))

# 15.3 Dadaji's noisy equations on the 17-hour clock.
s = 3
rows = [(5, 1), (8, -1), (11, 0), (2, 1)]  # (a, noise e)
p("§15.3", "Raghav's secret s = %d, on a clock of %d hours" % (s, CLOCK))
public = []
for a, e in rows:
    exact = a * s
    b = on_clock(exact + e)
    public.append((a, b))
    p("§15.3", "a = %d: %d × %d = %d%s; noise %+d; b = %d" % (a, a, s, exact, round_clock(exact), e, b))
p("§15.3", "the open card: %s" % ", ".join("(%d, %d)" % ab for ab in public))
# without noise, one division would give s back: a = 5, b = 15
p("§15.3", "with no noise, b = 15 for a = 5, and 5 × 3 = 15: s found at once")
alone = [next(x for x in range(CLOCK) if on_clock(a * x) == b) for a, b in public]
p("§15.3", "each row alone: s = %s; row 1: 5 × 10 = 50, 50 - 34 = %d" % (", ".join(str(x) for x in alone), on_clock(50)))
p("§15.3", "rows 2 to 4 alone: 8 × 5 = 40, 40 - 34 = %d; 11 × 3 = 33, 33 - 17 = %d; 2 × 12 = 24, 24 - 17 = %d" % (
    on_clock(40), on_clock(33), on_clock(24)))
# Ira locks the bit 1 using rows 1 and 3
A = on_clock(public[0][0] + public[2][0])
B = on_clock(public[0][1] + public[2][1])
p("§15.3", "Ira adds rows 1 and 3: a = 5 + 11 = 16; b = 16 + 16 = 32%s" % round_clock(32))
HALF = 8
B1 = on_clock(B + HALF)
p("§15.3", "to send a 1 she adds half the clock: %d + 8 = %d%s; she posts (%d, %d)" % (B, B + HALF, round_clock(B + HALF), A, B1))
left = B1 - A * s
p("§15.3", "Raghav: %d - %d × %d = %d - %d = %d%s" % (B1, A, s, B1, A * s, left, round_clock(left)))
p("§15.3", "%d is 8 plus the noise 1 + 0 = 1: near half the clock, so the bit is 1" % on_clock(left))
B0 = B
left0 = B0 - A * s
p("§15.3", "a 0 instead: %d - %d = %d%s: near 0, so the bit is 0" % (B0, A * s, left0, round_clock(left0)))

# 15.4 ML-KEM-768's sizes
poly = 256 * 12 // 8
p("§15.4", "one row of 256 numbers, 12 bits each: 256 × 12 ÷ 8 = %d bytes" % poly)
ek = 3 * poly + 32
p("§15.4", "ek: 3 × %d + 32 = %d bytes" % (poly, ek))
dk = 3 * poly + ek + 32 + 32
p("§15.4", "dk: 3 × %d + %d + 32 + 32 = %d bytes" % (poly, ek, dk))
ct = 3 * 256 * 10 // 8 + 256 * 4 // 8
p("§15.4", "ct: 3 × 256 × 10 ÷ 8 + 256 × 4 ÷ 8 = 960 + 128 = %d bytes" % ct)
p("§15.4", "ACVP keyGen: 25 + 25 + 25 = %d" % (25 * 3))
p("§15.4", "ACVP encapDecap: 3 × (25 + 10 + 10 + 10) = %d" % (3 * (25 + 10 + 10 + 10)))
p("§15.4", "ML-KEM-768 alone: 25 + 55 = %d of %d" % (25 + 55, 75 + 165))

# 15.5 The two letters of one round, on the wire
offer = 8 + ek
answer = 8 + ct
p("§15.5", "offer: 8 + %d = %d bytes; answer: 8 + %d = %d bytes" % (ek, offer, ct, answer))
p("§15.5", "both letters: 1,192 + 1,096 = %s bytes posted in the open" % format(offer + answer, ","))
p("§15.5", "the key for the slot: Kdf1(ss, 14 + 32 + 32 + 4 = %d bytes of label, keys and round)" % (14 + 32 + 32 + 4))


def padded(n):
    return (n + 15) // 16 * 16


# 15.6 Inside the tunnel: when a round runs, and one offer letter hop by hop
p("§15.6", "a round when the keys are 120 × 5 ÷ 6 = %d s old, %d s before the rekey; in the lab, 12 times faster: %.1f s and %.1f s"
  % (120 * 5 // 6, 120 - 120 * 5 // 6, 100 / 12, 20 / 12))
for name, body in (("offer", offer), ("answer", answer)):
    inner = body + 8 + 20
    pad = padded(inner)
    letter = pad + 32
    wire = letter + 8 + 20
    p("§15.6", "%s inside: %d + 8 + 20 = %d, padded to %d; sealed letter %d + 32 = %d; on the wire %d + 8 + 20 = %d"
      % (name, body, inner, pad, pad, letter, letter, wire))
t0 = 0.080
p("§15.6", "0 ms, Raghav's box: keygen 0.080 ms (measured on the Mac), then 1264 + 8 + 20 = 1292 bytes leave")
bits = 1292 * 8
t1 = t0 + bits / 100e6 * 1000
p("§15.6", "Ganpat kaka's gate: 1292 × 8 = %d bits at 100,000,000 a second = %.3f ms; 0.080 + %.3f = %.2f ms"
  % (bits, bits / 100e6 * 1000, bits / 100e6 * 1000, t1))
t2 = t1 + 30
p("§15.6", "Ekta's Wi-Fi: %.2f + 30 (across the internet, an assumption) = %.2f ms" % (t1, t2))
t3 = t2 + bits / 20e6 * 1000
p("§15.6", "Ira's laptop: %d bits at 20,000,000 a second = %.3f ms; %.2f + %.3f = %.2f ms"
  % (bits, bits / 20e6 * 1000, t2, bits / 20e6 * 1000, t3))
p("§15.6", "the answer leaves after encaps: %.2f + 0.093 = %.2f ms" % (t3, t3 + 0.093))
p("§15.6", "through Tanvi's relay (chapter 13: 2 + 1 + 32 = 35 bytes more): 1264 + 35 = %d, 1168 + 35 = %d bytes" % (
    1264 + 35, 1168 + 35))

p("§15.6", "figure 15.2, on Manav's clock (letter 1 at Raghav's 0.123 s): rounds 2 and 3 at 8.532 - 0.123 = %.1f s and 18.734 - 0.123 = %.1f s; Ekta kept %d letters" % (8.532 - 0.123, 18.734 - 0.123, 108))
p("§15.6", "the book's run: the offer 0.154 - 0.123 = %.3f s after letter 1; the key waits %.3f - %.3f = %.1f s"
  % (0.154 - 0.123, 10.400, 8.532, 10.400 - 8.532))

# 15.8 Manav's four recordings: what each run adds to the notes, pings and keepalives
p("§15.8", "three runs: 3 notes + 29 pings + 29 answers + 30 keepalives = %d" % (3 + 29 + 29 + 30))
p("§15.8", "the ML-KEM run: 3 + 58 + 31 keepalives = %d, + 4 rounds × 2 letters = %d + 8 = %d"
  % (3 + 58 + 31, 3 + 58 + 31, 3 + 58 + 31 + 8))
p("§15.8", "the hashed run: 91 + 4 copies of the starting key = %d" % (91 + 4))

# 15.9 Costs
round_letters = 1264 + 1168
round_wire = 1292 + 1196
p("§15.9", "one round: 1264 + 1168 = %d bytes of letters" % round_letters)
p("§15.9", "on the wire, 28 more each: 1292 + 1196 = %d bytes" % round_wire)
p("§15.9", "beside one handshake: 148 + 92 = %d bytes of letters" % (148 + 92))
rounds = 24 * 60 * 60 // 120
p("§15.9", "a busy day: 24 × 60 × 60 ÷ 120 = %d rounds" % rounds)
day = rounds * round_wire
p("§15.9", "%d × %d = %d bytes; ÷ 1048576 bytes in a MiB = %.2f MiB per pair" % (rounds, round_wire, day, day / 1048576))
p("§15.9", "time on the Mac: 80 + 93 + 95 = %d µs of ML-KEM per round" % (80 + 93 + 95))

if "--answers" in sys.argv:
    print("-- answers --")
    # 1: send a 1 using rows 2 and 4
    A2 = on_clock(8 + 2)
    B2 = on_clock(public[1][1] + public[3][1])
    B21 = on_clock(B2 + HALF)
    l2 = on_clock(B21 - A2 * s)
    p("§15.12", "1: rows 2 and 4: a = 8 + 2 = %d, b = %d + %d = %d; %d + 8 = %d%s: she posts (%d, %d); %d - %d × 3 = %d%s: noise -1 + 1 = 0, so 8 exactly: a 1"
      % (A2, public[1][1], public[3][1], B2, B2, B2 + HALF, round_clock(B2 + HALF), A2, B21, B21, A2, B21 - A2 * s,
         round_clock(B21 - A2 * s)))
    del l2
    # 2: ML-KEM-1024: k = 4, du = 11, dv = 5
    ek4 = 4 * poly + 32
    ct4 = 4 * 256 * 11 // 8 + 256 * 5 // 8
    p("§15.12", "2: ML-KEM-1024: ek 4 × 384 + 32 = %d; ct 4 × 256 × 11 ÷ 8 + 256 × 5 ÷ 8 = 1408 + 160 = %d" % (ek4, ct4))
    # 3: a round every 10 minutes
    r3 = 24 * 60 * 60 // 600
    p("§15.12", "3: every 10 minutes: %d rounds × %d = %d bytes a day" % (r3, round_wire, r3 * round_wire))
