# Chapter 3 war stories

## 1. The same noise, two runs apart (the typed key's restart)

What happened: rerunning `code/ch03-seal/run.sh` to pick up a relabelled example, I compared Ekta's capture of the
first sealed card with the previous run's. Different runs, minutes apart, different pings (new id, time stamp and
checksums), yet the sealed bytes at the same offsets were the same in most places:

    run 1, 11:59:18  0x0020:  0000 0000 e465 ccb9 2785 6f89 0b9b 793e
    run 3, 12:04:38  0x0020:  0000 0000 e465 ccb9 6181 6f89 0b9b bf3a

Cause (proved): the counter starts at 0 every time `pouch tunnel` starts, and the key is typed, so it is the same
key; counter 0 gives the same nonce, so the same keystream. Bytes 28..35 of the UDP payload are the counter (0); the
sealed ping begins at byte 36 = 0x24, and the first 4 bytes of a ping (`45 00 00 54`) are the same in every run, so
`e465 ccb9` repeats; bytes 4..5 (the IP identity number) differ, so `2785` vs `6181` differ. XOR of the two equals
XOR of the two pings there (section 3.3's fixed nonce, through a restart). This became section 3.14 and the
chapter's wall, with a deliberate restart run in vm.sh (`results/raw/ch03-restart.txt`).

## 2. An mDNS card in Ekta's capture

What happened: run 2's check `grep -q 'UDP, length 84' ch03-naked.txt` failed. Ekta's `tcpdump -c 1 -i eth0 udp`
caught an IPv6 multicast DNS query (port 5353, naming the VM's own host name) before the ping's card. Fix: capture
`udp port 7701` only (vm.sh). The lead met the same thing in chapter 2 (its vm.sh now captures one port).

## 3. One key for both directions would reuse a nonce on the first ping

Not a bug that shipped, but the design question that made the tunnel take two keys: with one typed key, Ira's
request (counter 0) and Raghav's reply (counter 0) would be sealed with the same key and nonce. A ping's reply repeats
the request's data, so the XOR of the two sealed cards would be mostly zeros, in plain view.
