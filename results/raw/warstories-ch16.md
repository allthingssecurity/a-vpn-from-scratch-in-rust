# War stories, chapter 16

## 1. Manav's fuzzer found pouch reading one byte of a four-byte type

What happened: the first full run of `ch16_fuzz` (1,000,000 changed inputs per door, seed 20261213) on pouch 0.15.0
accepted letters 1, 3 and 4 whose only changes were in bytes 1 to 3, the three reserved bytes after the type.

Evidence: the same run with the fuzzer's "accepted with changes only in bytes" report, pouch's type check put back to
the old one-byte form (the writer's run, the Mac, 2026-12-13):

```
  letter 1 (148 bytes)           1000000 inputs, 12957 accepted, 0 panics, 1.2 s
    accepted with changes only in bytes 132-147
  letter 1, mac1 refitted        1000000 inputs, 31654 accepted, 0 panics, 10.5 s
    accepted with changes only in bytes 1-7, 116-147
  letter 2 (92 bytes)            1000000 inputs, 1 accepted, 0 panics, 1.8 s
    accepted with changes only in bytes 84
  letter 3, cookie reply (64)    1000000 inputs, 12675 accepted, 0 panics, 0.5 s
    accepted with changes only in bytes 1-7
  letter 4, transport            1000000 inputs, 7687 accepted, 0 panics, 0.2 s
    accepted with changes only in bytes 1-7
  mac1 and mac2, called direct   1000000 inputs, 12806 accepted, 0 panics, 1.0 s
```

After the fix (`results/raw/ch16-fuzz.txt`): letter 1 with mac1 refitted, 29,212 accepted, changes only in bytes 4-7
and 116-147; letter 3, 7,779, bytes 4-7; letter 4, 5,056, bytes 4-7.

Cause, proved from the referees' source: the Linux kernel compares the first four bytes as one little-endian number
(`SKB_TYPE_LE32` in drivers/net/wireguard/receive.c at v7.3, `struct message_header { __le32 type; }` in messages.h),
and wireguard-go does the same (`msgType := binary.LittleEndian.Uint32(packet[:4])`, device/receive.go line 137 at
b3bc704). pouch read `msg[0]`. Nothing leaked (the bytes carry nothing), but pouch could be told apart from both
referees from outside. Fix: `messages::is_type`, used by `read_initiation`, `read_response_with`, `Jar::received` and
`transport::outside`; test `the_three_reserved_bytes_must_be_zero`.

## 2. mac1_fits and mac2_fits panicked on short input

What happened: the door that calls the two cheap checks directly, on pouch 0.15.0 plus the fuzzer:

```
  mac1 and mac2, called direct   1000000 inputs, 12806 accepted, 75157 panics, 3.2 s
    first panic: 28 bytes: 01000000070000005dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d
```

Cause: both start with `msg.len() - 32` (mac1) or `msg.len() - 16` (mac2); in a release build the subtraction wraps
and the slice that follows panics. Every caller in pouch 0.15.0 checked the length first (`admit` in up_cmd.rs checks
for 148 bytes; `pretend-quantum` for 148 and 92), so no letter from the network reached it. Fix: a short input is
"no fit"; test `a_short_letter_is_no_fit_not_a_panic`.

## 3. A kill switch that stops the program, not only the packet

The first kill-switch run stopped with a Python traceback: the card's `sendto` got `PermissionError: [Errno 1]
Operation not permitted` from the nftables drop rule, and `set -e` ended the script. That is the kill switch working
(the kernel refuses the send locally, so the program is told at once, unlike a ping that times out). The script now
prints "not sent: Operation not permitted" and goes on.

## 4. The fwmark rules do not stop TunnelVision

Expected by some readers of chapter 9, measured here: `ip rule add table main suppress_prefixlength 0` skips only the
main table's length-0 entries, so option 121's /32 is used before the tunnel's table is asked. The same with
`wg-quick` and the kernel's WireGuard (`results/raw/ch16-leak-wg-quick.txt`).
