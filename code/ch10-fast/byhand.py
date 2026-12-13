#!/usr/bin/env python3
"""Chapter 10, "Fast enough to forget it is there": every number the chapter
works by hand, in the order the chapter shows them. Python 3.9 or newer, standard
library only. `--answers` adds the "Your turn" answers.

    python3 code/ch10-fast/byhand.py [--answers]

The measured numbers it starts from (799 Mbit/s, 2.61 us, ...) are quoted from
results/raw/ch09-bulk.txt and results/raw/ch10-*.txt; everything else is
arithmetic on them."""
import sys

MB = 1000 * 1000          # a megabyte, as iperf3's "Mbits" count: decimal
MIB = 1024 ** 2           # iperf3's "MBytes" are 2^20 bytes
GIB = 1024 ** 3           # iperf3's "GBytes" are 2^30 bytes


def show(section, text):
    print(f"§{section} {text}")


# 10.1: chapter 9's pouch, three runs (ch09-bulk.txt; ch10-steps.txt and ch10-table.txt, TCP medians)
pouch9, kernel = 799, 4523
show("10.1", f"chapter 9's pouch in three runs: {pouch9}, 955 and 897 Mbit/s")

# 10.2: bits and bytes, chapter 9's 10-second copy (results/raw/ch09-bulk.txt)
mbs = pouch9 / 8
show("10.2", f"{pouch9} Mbit/s / 8 = {mbs:.3f} MB/s")
mb10 = mbs * 10
show("10.2", f"10 s at {mbs:.3f} MB/s = {mb10:,.2f} MB = {mb10 * MB:,.0f} bytes")
show("10.2", f"{mb10 * MB:,.0f} bytes / {MIB:,} = {mb10 * MB / MIB:.1f}, iperf3's '953 MBytes'")
kb = kernel * 10 / 8 * MB
show("10.2", f"the kernel: {kernel} * 10 / 8 = {kernel * 10 / 8:,.2f} MB = {kb:,.0f} bytes"
     f" / 2^30 = {kb / GIB:.2f}, iperf3's '5.27 GBytes'")
show("10.2", f"500 MB * 8 = {500 * 8:,} Mbit")
show("10.2", f"4,000 Mbit / {pouch9} Mbit/s = {4000 / pouch9:.2f} s")
show("10.2", f"4,000 Mbit / {kernel:,} Mbit/s = {4000 / kernel:.2f} s")
show("10.2", f"the kernel / pouch = {kernel:,} / {pouch9} = {kernel / pouch9:.2f}")

# 10.3: the budget of one packet at 1 Gbit/s
bits = 1420 * 8
per_us = 1_000_000_000 // 1_000_000
budget = bits / per_us
show("10.3", f"1,420 bytes * 8 = {bits:,} bits")
show("10.3", f"1 Gbit/s = 1,000,000,000 bits in 1,000,000 us = {per_us:,} bits a us")
show("10.3", f"{bits:,} bits / {per_us:,} bits a us = {budget:.2f} us a packet")
show("10.3", f"1,000,000 us / {budget:.2f} us = {1e6 / budget:,.0f}, about 88,000 packets a second")
show("10.3", f"at 10 Gbit/s: {budget:.2f} / 10 = {budget / 10:.2f} us a packet")
show("10.3", f"dadaji's samples: 30 of 100 notes = {100 * 30 / 100:.0f}%")
show("10.3", f"Ira's pouch, the sums: ChaCha20 28.8% + Poly1305 6.3% = {28.8 + 6.3:.1f}%, about a third")

# 10.4: blocks per letter
blocks = -(-1420 // 64)
show("10.4", f"1,420 bytes / 64 = {1420 / 64:.2f}, so {blocks} blocks of keystream, plus block 0 for Poly1305")
show("10.4", f"four at a time: {blocks} blocks = {blocks // 4} runs of 4 and one of {blocks % 4}")
show("10.4", "products per block: 5 * 5 = 25 with five pieces, 3 * 3 = 9 with three")
pblocks = -(-1420 // 16) + 1
show("10.4", f"Poly1305 over 1,420 bytes: {-(-1420 // 16)} blocks of 16, plus 1 of lengths = {pblocks}")
show("10.4", f"{pblocks} * 25 = {pblocks * 25:,} small products before, {pblocks} * 9 = {pblocks * 9} after")
show("10.4", f"(curious) 2^44 * 2^88 = 2^{44 + 88} = 2^130 * {2 ** 132 // 2 ** 130}: wraps round times 5 * 4 = {5 * 4}")
# measured on the Mac (results/raw/ch10-speed-mac.txt): a whole seal, chapter 9's way and chapter 10's; Poly1305
seal9, seal10, poly10 = 2.61, 1.74, 0.46
show("10.4", f"seal {seal9} / {seal10} = {seal9 / seal10:.1f} times as fast")
show("10.4", f"chapter 9's seal: {seal9} us of {budget:.2f} = {100 * seal9 / budget:.0f}%")
show("10.4", f"chapter 10's seal: {seal10} us of {budget:.2f} = {100 * seal10 / budget:.0f}%")
show("10.4", f"(figure 10.2) on the cable: 1,420 + 32 + 20 + 8 = 1,480 bytes at 1 Gbit/s = {1480 * 8 / 1000:.2f} us")

# 10.5: system calls per 32 letters
n = 32
show("10.5", f"chapter 9, {n} letters, Ira's side: {n} reads + {n} sends = {2 * n} calls")
show("10.5", f"chapter 9, {n} letters, Raghav's side: {n} receives + {n} writes = {2 * n} calls")
show("10.5", f"chapter 10, Ira's side: 1 poll + {n} reads + 1 empty read + 1 sendmmsg = {n + 3} calls")
show("10.5", f"chapter 10, Raghav's side: 1 recvmmsg + {n} writes = {n + 1} calls")
show("10.5", f"per letter, chapter 9: {2 * n} / {n} = {2 * n // n} on each side")
show("10.5", f"per letter, chapter 10: {n + 3} / {n} = {(n + 3) / n:.2f} (Ira), {n + 1} / {n} = {(n + 1) / n:.2f} (Raghav)")

# 10.5: the steps (results/raw/ch10-steps.txt, TCP medians, Mbit/s)
step0, step3 = 955, 2002
show("10.5", f"batches of 32 against chapter 9's pouch: {step3:,} / {step0} = {step3 / step0:.2f}")

# 10.7: the table (results/raw/ch10-table.txt, TCP medians, Mbit/s)
before_tcp, pouch_tcp, wggo_tcp, kernel_tcp = 897, 2144, 3574, 4724
show("10.7", f"pouch 0.10 / pouch 0.9 = {pouch_tcp:,} / {before_tcp} = {pouch_tcp / before_tcp:.2f}")
show("10.7", f"500 MB = 4,000 Mbit at {before_tcp} Mbit/s = {4000 / before_tcp:.2f} s;"
     f" at {pouch_tcp:,} Mbit/s = {4000 / pouch_tcp:.2f} s")
show("10.7", f"wireguard-go / pouch 0.10 = {wggo_tcp:,} / {pouch_tcp:,} = {wggo_tcp / pouch_tcp:.2f}")
show("10.7", f"the kernel / pouch 0.10 = {kernel_tcp:,} / {pouch_tcp:,} = {kernel_tcp / pouch_tcp:.2f}")

# 10.8: Manav's run (results/raw/ch10-manav.txt)
show("10.8", f"1.26 / {pouch_tcp:,} = {1.26 / pouch_tcp:.4f}, under a thousandth")

# 10.9: Raghav's quick fixes
window = 127 * 64
show("10.9", f"Poly1305 of chapter 10's seal: {poly10} / {seal10} = {100 * poly10 / seal10:.0f}%")
show("10.9", f"a window 8 times bigger: 8 * {window:,} = {8 * window:,} counters, one bit each:"
     f" {8 * window // 8:,} bytes, against {window // 8:,}")
show("10.9", f"a batch of 32 letters can come out of order by at most 31: 31 < {window:,}")

# 10.10: at home
show("10.10", f"500 MB: 4,000 / {pouch_tcp:,} = {4000 / pouch_tcp:.2f} s, against 4,000 / {before_tcp}"
     f" = {4000 / before_tcp:.2f} s")

if "--answers" in sys.argv:
    print("-- answers --")
    show("10.11", f"1. 250 Mbit/s / 8 = {250 / 8:.2f} MB/s; 500 MB takes 500 / 31.25 = {500 / 31.25:.0f} s")
    pps9000 = 1_000_000_000 / (8920 * 8)
    show("10.11", f"2. 8,920 bytes * 8 = {8920 * 8:,} bits / 1,000 bits a us = {8920 * 8 / 1000:.2f} us each,"
         f" {pps9000:,.0f} a second")
    show("10.11", f"3. 128 letters a batch: 1 + 128 = {1 + 128} calls on Raghav's side, {129 / 128:.3f} a letter")
