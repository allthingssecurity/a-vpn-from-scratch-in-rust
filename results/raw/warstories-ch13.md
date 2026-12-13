# War stories, chapter 13 (Tanvi's relay)

## 1. pouch died when STUN got no answer: "Resource temporarily unavailable"

**What happened.** The first `noudp` run (Ekta's box dropping every UDP letter) printed, in both pouches' logs, the
fallback line (`no direct way: no answer from 192.0.2.50:3478`, then `goes through Tanvi's relay`) and then
`pouch: error: Resource temporarily unavailable (os error 11)`. Ira's ping said `+3 errors, 100% packet loss`.

**Evidence.** The same binary ran the strict-gate `relay` mode a minute earlier with three of three pings. The only
difference: there, STUN and the meeting point answered; here, they did not.

**Cause.** Chapter 12's `find_peer` sets a 500 ms read timeout on the tunnel's socket while it waits for STUN and
the meeting point, and `knock` clears it when it finishes. A STUN question with no answer returns early with an
error, before `knock` runs, so the timeout stayed. The tunnel's receiving thread then woke every 500 ms with
`EAGAIN` (error 11) and treated it as fatal. Chapter 12 never met it: there, a missing answer ended pouch anyway.

**Fix.** `pouch up` clears the read timeout itself after the punching step, whatever happened in it.

## 2. The first TCP-inside-TCP run said the relay was four times faster

**What happened.** The first `meltdown` run (netem, 10 ms and 1% loss each way on Ekta's line, no rate limit) gave
direct 35 Mbit/s and relayed 94 at 0% loss, and direct 5 and relayed 28 at 1%. The relay, which adds a hop, came
out far ahead.

**Cause.** Two things made it unfair. The veth cards glue TCP segments into pieces of up to 64 KB (offloads), and
netem drops or keeps a whole piece: the relay's outer TCP lost a few big pieces where the direct tunnel's UDP lost
many 1,452-byte letters, so "1%" was far less of the relay's bytes. And with no rate limit, the direct tunnel's
burst at 1.7 Gbit/s overflowed netem's default queue of 1,000 packets during the 10 ms delay, a loss of its own.

**Fix.** `lossy()` turns the offloads off on both ends of that link (`ethtool -K ... gso off tso off gro off`) and
gives netem a 50 Mbit/s rate and a queue of 10,000. The direct number then matches the textbook estimate (6.7
Mbit/s at 20 ms and 1%), and the comparison is fair.

## 3. The fix that cut the relay

The first `upgrade` run turned the provider's gate ordinary with `conntrack -F`, emptying its whole register. That
struck out the TCP line of Raghav's connection to Tanvi's relay as well as the UDP ones; the next segment Raghav's
box sent met a gate that no longer knew it, and the connection died (`relay stream: Connection reset by peer`). With
the relay gone and the first retry's knocks aimed at a port the meeting point had from before the change, the tunnel
stopped. The script now deletes only the UDP lines (`conntrack -D -p udp`) and waits 35 s, long enough for a second
retry round, so a provider changing its box is what the run shows, not the lab cutting a connection a real provider
would have kept.
