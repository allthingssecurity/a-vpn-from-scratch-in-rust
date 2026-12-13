# War stories, chapter 12 (hole punching)

## 1. The IPv6 wall counted 0, then 4, for 3 knocks

**What happened.** The `ipv6` mode's first part has Ira knock three times at Raghav's box's own IPv6 address, with
nobody inside writing back, then reads the `wall6` counter on Ganpat kaka's gate. The first runs printed `0 letters,
0 bytes`, although `pouch punch` had sent three knocks. Reading the counter again by hand a few seconds later showed
`4 letters, 304 bytes`.

**Evidence.** 304 = 4 × 76: four IPv6 knocks of 28 + 8 + 40 bytes. The knocks were there; they had simply not reached
the wall yet when it was read. A fourth one was the first knock of the next part, sent before the counter was read
again.

**Cause.** IPv6 has no ARP: each hop first asks for the next hop's link address with neighbour discovery (ICMPv6
neighbour solicitation and advertisement). In a freshly built lab every namespace's neighbour table is empty, so the
first IPv6 letters waited at each hop (Ira to Ekta's box, Ekta's box to the net, the net to the provider, the provider to the
gate) while the routers asked, and the script, with a 1,000 ms linger, read the counter before they arrived. IPv4 in
the same lab had no visible delay because the earlier STUN questions had already filled the ARP tables.

**Fix.** The first part lingers 2,000 ms, and the script prints the wall's counter only after `pouch punch` returns.
The count is now `3 letters, 228 bytes` every run. The `wall6` table accepts `ipv6-icmp` so that neighbour discovery
itself is never turned away (without that line, no IPv6 letter crosses the wall at all, knock or not).

## 2. Router solicitations in the tunnel's log

**What happened.** After the lab gave every namespace IPv6, each pouch's log started with `the TUN gave 48 bytes:
IPv6 fe80::... to ff02::2, ICMPv6 router solicitation`, which pouch then dropped (no peer's AllowedIPs covers
`ff02::2`).

**Cause.** With IPv6 on in the namespace, the kernel gives the new `pouch0` card a link-local address and sends router
solicitations from it, as it does for any new card.

**Fix.** `card()` in `netns.sh` turns IPv6 off on `pouch0` only (`net.ipv6.conf.pouch0.disable_ipv6=1`): the tunnel
in this chapter carries IPv4, and the IPv6 is on the outside, between the gates.

## 3. "endpoint not known yet", after the meeting point had said where

**What happened.** The first `pouch up --meet` runs printed `peer Raghav ..., endpoint not known yet` a line after
`the hole is open both ways`.

**Cause.** `up()` printed each peer from the config file before the punch's result was copied into peer 0's endpoint.

**Fix.** The endpoint found by the meeting point is set first, and the peer line prints the endpoint pouch will use.
