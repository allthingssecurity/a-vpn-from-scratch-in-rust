#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Chapter 7, "Keys that change every two minutes": every number the
chapter works by hand, in the order it shows them, done again in Python
(3.9 or newer, standard library only), so a bug in pouch's Rust cannot both
make a number and confirm it.

    python3 code/ch07-timers/byhand.py            # the chapter's numbers
    python3 code/ch07-timers/byhand.py --answers  # and the Your turn answers

The jitter values and clock readings below are copied from the lab runs
(results/raw/ch07-drop.txt, ch07-quiet.txt): pouch's randomness there is
seeded, so they are the same on every run.
"""
import sys

# The whitepaper's table, section 6.1 (seconds)
REKEY_AFTER_TIME = 120
REJECT_AFTER_TIME = 180
REKEY_ATTEMPT_TIME = 90
REKEY_TIMEOUT = 5
KEEPALIVE_TIMEOUT = 10
JITTER_MAX_MS = 334
FUTURE_LIMIT = 600  # pouch's own rule (CVE-2021-46873)


def say(section, text):
    print("§%s %s" % (section, text))


# §7.2 the first two timers
say("7.2", "Rekey-After-Time %d s, Reject-After-Time %d s" % (REKEY_AFTER_TIME, REJECT_AFTER_TIME))
say("7.2", "a key is used for sealing from 0 s to %d s and then rests in the previous slot "
    "until %d s: %d s of spare time" % (REKEY_AFTER_TIME, REJECT_AFTER_TIME, REJECT_AFTER_TIME - REKEY_AFTER_TIME))

# §7.3 the three slots, the kernel's way (noise.c), over five minutes
slots = {"Ira": [None, None, None], "Raghav": [None, None, None]}  # previous, current, next
born = {}


def show(t, who, what):
    p, c, n = slots[who]
    say("7.3", "%7.3f s %-6s %-38s previous %s, current %s, next %s"
        % (t / 1000.0, who, what, p or "-", c or "-", n or "-"))


def add(who, key, initiator):
    p, c, n = slots[who]
    if initiator:
        old = n if n else c
        slots[who] = [old, key, None]
    else:
        slots[who] = [None, c, key]


def confirm(who):
    p, c, n = slots[who]
    if n:
        slots[who] = [c, n, None]


def wipe(who, now):
    slots[who] = [k if k and now - born[k] < REJECT_AFTER_TIME * 1000 else None for k in slots[who]]


for key, t in (("A", 0), ("B", 120000), ("C", 240000)):
    if key == "C":
        wipe("Raghav", 180000)
        show(180000, "Raghav", "wipes A, 180 s old")
        wipe("Ira", 180001)
        show(180001, "Ira", "wipes A, 180 s old")
    born[key] = t
    add("Raghav", key, False)
    show(t, "Raghav", "writes letter 2")
    add("Ira", key, True)
    show(t + 1, "Ira", "reads letter 2")
    confirm("Raghav")
    show(t + 2, "Raghav", "opens Ira's first letter under them")

# §7.4 the limits on letters
say("7.4", "Rekey-After-Messages 2^60 = %d" % 2 ** 60)
say("7.4", "Reject-After-Messages 2^64 - 2^13 - 1 = %d" % (2 ** 64 - 2 ** 13 - 1))
say("7.4", "at a million letters a second, 2^60 letters take %.0f years" % (2 ** 60 / 1e6 / 31557600))

# §7.6 the stolen laptop (results/raw/ch07-thief-long.txt)
say("7.6", "Ekta's log: 1153 letters before the rekey at 120.1 s + 841 after = %d" % (1153 + 841))
say("7.6", "the thief opens 207.5 - 120.1 = %.1f s of the run; 1153 / 120.1 = %.1f and 841 / %.1f = %.1f "
    "letters a second" % (207.5 - 120.1, 1153 / 120.1, 207.5 - 120.1, 841 / (207.5 - 120.1)))

# §7.7 retries: the jitter pouch drew in the run (ms), seeded
jitters = [23, 216, 55, 296, 4]
for i, j in enumerate(jitters[:4]):
    say("7.7", "try %d waits 5 s + %d ms = %.3f s" % (i + 1, j, 5 + j / 1000.0))
say("7.7", "90 / 5 = %d tries" % (REKEY_ATTEMPT_TIME // REKEY_TIMEOUT))
say("7.7", "18 letters 1, each followed by a wait of 5 s: 18 × 5 = 90 s, plus at most "
    "18 × 0.334 = %.3f s of jitter" % (18 * 0.334))
say("7.7", "divided by 10: 90 s / 10 = 9 s, plus jitter; pouch gave up at 9.403 s")

# §7.8 keepalives, and the late rekey
say("7.8", "the empty letter: 16 + 0 + 16 = 32 bytes; on the wire 32 + 8 + 20 = 60")
say("7.8", "Ira's note at 2.013 s + 10 s = 12.013 s (the kernel's empty letter came at 12.030 s)")
say("7.8", "Raghav's note at 15.026 s + 10 s = 25.026 s (pouch's empty letter went at 25.035 s)")
say("7.8", "the other side gives up hearing after 10 + 5 = 15 s")
late = REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
say("7.8", "the late rekey: %d - %d - %d = %d s" % (REJECT_AFTER_TIME, KEEPALIVE_TIMEOUT, REKEY_TIMEOUT, late))

# §7.9 the whole table
say("7.9", "Rekey-After-Time %d s, Reject-After-Time %d s, Rekey-Attempt-Time %d s, "
    "Rekey-Timeout %d s, Keepalive-Timeout %d s"
    % (REKEY_AFTER_TIME, REJECT_AFTER_TIME, REKEY_ATTEMPT_TIME, REKEY_TIMEOUT, KEEPALIVE_TIMEOUT))

# §7.10 TAI64N by hand
base = 2 ** 62 + 10
say("7.10", "1797120000 in hex: %#x" % 1797120000)
say("7.10", "2^62 = %#018x; + 0x6b1de000 = %#018x; + 10 (0xa) = %#018x"
    % (2 ** 62, 2 ** 62 + 0x6b1de000, 2 ** 62 + 0x6b1de000 + 10))
for secs in (1797120000, 4102444800):
    label = base + secs
    say("7.10", "%d s since 1970 + 2^62 + 10 = %#018x; letter 1 carries %016x00000000" % (secs, label, label))
clock = "400000006b1de00f02000000"  # try 2 in the drop run
say("7.10", "%s: first 8 bytes %s, last 4 bytes %s" % (clock, clock[:16], clock[16:]))
say("7.10", "seconds: 0x0f - 0x0a = 15 - 10 = %d s after the start" % (0x0f - 0x0a))
say("7.10", "nanoseconds: 0x02000000 = 2 × 0x01000000 = 2 × %d = %d ns, about %.3f s"
    % (2 ** 24, 2 * 2 ** 24, 2 * 2 ** 24 / 1e9))
say("7.10", "2^24 ns = %d ns, about %.1f ms: the low 24 bits of the nanoseconds are cleared"
    % (2 ** 24, 2 ** 24 / 1e6))
n = 34000000  # try 2 in the drop run went out 5.034 s after the start
say("7.10", "0.034 s = %d ns with the low 24 bits cleared: %d (%#010x), 2 steps of 16.8 ms"
    % (n, n & ~0xffffff, n & ~0xffffff))

# §7.11 the far clock
ahead = 4102444800 - 1797120000
say("7.11", "2100-01-01 is %d s after 2026-12-13 00:00:00, about %.1f years"
    % (ahead, ahead / 31557600))
say("7.11", "the log's %d s is %d s less: Raghav's clock was %d h %d min %d s past the book's start"
    % (2305293057, ahead - 2305293057, (ahead - 2305293057) // 3600, (ahead - 2305293057) % 3600 // 60,
       (ahead - 2305293057) % 60))
say("7.11", "pouch's rule: at most %d s = %d minutes ahead" % (FUTURE_LIMIT, FUTURE_LIMIT // 60))

# §7.12 the stolen laptop, timers divided by 10 (results/raw/ch07-thief.txt)
say("7.12", "Ekta's log: 115 (keys A) + 117 (keys B) + 55 (keys C) = %d letters" % (115 + 117 + 55))
say("7.12", "pouch's rule: the thief opens 117 + 55 = %d, 115 stay shut; "
    "Raghav's fix: %d + 115 = %d, none shut" % (117 + 55, 117 + 55, 117 + 55 + 115))
per = 148 + 92 + 32
wire = per + 3 * 28
say("7.12", "one handshake: 148 + 92 + 32 = %d bytes, %d on the wire with 3 × 28 of headers" % (per, wire))
say("7.12", "every second for a day: %d × 86400 = %d bytes, about %.1f MiB"
    % (wire, wire * 86400, wire * 86400 / 2 ** 20))
say("7.12", "every 120 s for a day: %d × 720 = %d bytes, about %.0f KiB"
    % (wire, wire * 720, wire * 720 / 1024.0))

# §7.13 a stranger's letters 1 (results/raw/ch07-speed.txt: about 34,000 refused a second)
say("7.13", "34000 letters a second × 176 bytes = %d bytes a second, about %.0f MB, %.0f megabits"
    % (34000 * 176, 34000 * 176 / 1e6, 34000 * 176 * 8 / 1e6))

if "--answers" in sys.argv:
    print("-- answers --")
    print("1. divided by 10: rekey after %.0f s, keys wiped at %.0f s, a keepalive after %.0f s, "
          "the late rekey at %.1f s" % (12, 18, 1, late / 10.0))
    c = "400000006b1de0140f000000"
    s = int(c[:16], 16) - base
    ns = int(c[16:], 16)
    print("2. %s: %d s since 1970 (%d s after pouch's start), %d ns: %.3f s after the start"
          % (c, s, s - 1797120000, ns, s - 1797120000 + ns / 1e9))
    print("3. 18 letters 1; 18 × 5 = 90 s plus up to %.3f s of jitter, so between 90 and %.3f s"
          % (18 * 0.334, 90 + 18 * 0.334))
