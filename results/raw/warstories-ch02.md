# War stories, chapter 2

## 1. utun cannot be opened in a session that cannot type a password

`pouch tun` on the Mac as an ordinary user fails at `connect()` on the utun control socket with `EPERM`
(`results/raw/ch02-mac-nonroot.txt`), exactly where the lab probe saw it. The writer's session had no way to
answer sudo's password prompt, so the two Mac commands that need `sudo` (`sudo ./target/release/pouch tun` and
`sudo ./target/release/pouch tunnel --peer 192.168.64.2:7701`, each with `sudo ifconfig utunN ...`) were not run.
What was checked instead: the macOS module compiles and is clippy clean; its pure parts (the 4-byte family
header: 2 and 30, never Linux's 10) are unit tested on both systems; and the VM's half of the Mac-to-VM tunnel was
driven from the Mac as an ordinary user with chapter 1's `carry` (`results/raw/ch02-machalf-*.txt`): the VM's
system delivered the 18-byte text to a listener on `10.9.0.2:9000`, and its reply went back out through the tunnel.

## 2. A TUN switched on with IPv6 and multicast is not quiet

The first `pouch tun` run printed a dozen packets before the ping: IGMP reports (40 bytes, to 224.0.0.22), an IPv6
router solicitation (48 bytes), MLD reports and mDNS announcements (82 to 198 bytes, to 224.0.0.251 and ff02::fb),
the system announcing its new card. The lab probe had turned IPv6 off and still saw one 40-byte packet. The
chapter's demo keeps them (one IPv6 packet is the chapter's example of version 6); the tunnel runs turn IPv6 off on
`pouch0`, and the Mac-half run also turns multicast off, so that `tcpdump -c 2` catches the cards it is meant to.
The mDNS cards carry the VM's own name, `lima-pouch-lab.local`, in plain text.

## 3. `--packet-info` breaks the tunnel two different ways

With Raghav's side opened without `IFF_NO_PI`: Ira's ping, written into his TUN, was taken by the `write` (no
error) and then dropped silently, because Linux read the ping's bytes 2-3, `00 54`, as the packet type. Raghav's
own ping went out of his TUN as 88 bytes beginning `00 00 08 00` and Ira's TUN refused the `write` with `EINVAL`
(`results/raw/ch02-pi-break.txt`).

## 4. A 1,528-byte outer card still got through

The plan was to show a too-big card failing. With the TUN at MTU 1,500 and `ping -s 1472`, pouch sent a 1,500-byte
UDP payload (1,528 on the wire) and the ping was answered: Linux's UDP socket cut the outer card into pieces
instead of refusing it (no `EMSGSIZE`). The pieces themselves were not captured; the chapter says "must have cut".
At MTU 1,472 the sender's own system cut the inner packet (1,468 + 52) before the TUN, and pouch's `describe`
first printed the second piece as "ICMP type 160" (it read a data byte as the ICMP type). Fixed: a packet whose
offset field is not 0 is now "a piece from byte N of a cut packet".

## 5. Clippy on Linux saw what clippy on the Mac could not

`tun::HEADER_LEN.min(n)` is fine on the Mac (4) but `0.min(n)` on Linux, which clippy flags
(`unnecessary_min_or_max`). Each system compiles only its own TUN module, so the Linux side was checked with clippy
inside the lab VM too. Replaced by a `bare()` helper.
