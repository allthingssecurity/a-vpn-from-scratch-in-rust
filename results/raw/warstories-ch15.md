# War stories, chapter 15 (a lock for 2040)

## 1. The first lockbox came back as a 576-byte "nobody here"

**What happened.** The first `record pq` run showed Raghav's round 1 sent, and no answer: Ira's pouch never logged a
lockbox, and the round waited for ever. Ekta's recording had one more letter than expected on Ira's side going back to
the press, sealed, of 608 bytes.

**Evidence.** Manav's tool, given every key, opened that letter: an ICMP "port unreachable" from 10.9.0.1, carrying the
first bytes of the 1,192-byte offer back (576 bytes inside the tunnel, 608 sealed). Raghav's offer had gone out 0.1 s
after the first handshake.

**Cause.** Both pouches start their post-quantum part on a thread of its own. Raghav's side sent its offer as soon as
the first handshake was done; Ira's side had not yet bound port 51821, so her laptop's kernel answered "nobody here",
through the tunnel, and the offer was lost. UDP does not resend.

**Fix.** The offering side resends its offer every second, up to ten times, until an answer comes; the answering side
keeps its last answer and sends it again if the same offer arrives twice (the test
`an_offer_sent_twice_gets_the_same_answer`), so a resent offer never makes two different keys. `pouch pq-psk` does
the same. Manav's tool now names the ICMP note for what it is instead of calling it a ping.

## 2. The hash-forward quick fix fell out of step, twice

**What happened.** The first `record quick-hash` runs had the second handshake failing: Ira's pouch sent letter 1
every 0.42 s or so (thirteen tries and more) and never got a letter 2 it could open, and Manav found dozens of
handshakes in a 30-second recording instead of three.

**Evidence.** In the first run, the two logs showed different fingerprints in the slot after the first rekey: Ira's
had been hashed forward once more than Raghav's. In the second run, Ira's log had no "extra lock slot" line at all,
and Manav's tool found a 128-byte sealed letter from Ira at 0.090 s holding an ICMP "port unreachable" right after
the starting key: the same lost first letter as story 1.

**Cause.** Two separate slips. First, each side hashes its slot forward once per session, when the keys are about
100 s old (here 8.3 s), and remembers which session it last did; Raghav's side recorded the session when it installed
the starting key and Ira's did not, so Ira hashed the brand-new key forward at once. Second, the starting key has no
answer, so the resend from story 1 did not cover it, and the first copy arrived before Ira's side listened.

**Fix.** Ira's side records the session when it installs the starting key, as Raghav's does. Raghav's side sends the
starting key three more times, a second apart, and Ira's side ignores a copy of a key it already has. In the final run
both slots held 81dbbdb3, then 62e6ea89, then 50cd6699, in step. The bug is a small picture of why the chapter prefers
a fresh KEM round with an answer: a scheme where both sides must count in step, with nothing to say "got it", breaks
quietly when they do not.

## 3. Round 1 raced the start (found by the Part 5 reader, fixed in pouch 0.15 and 1.0)

**What happened.** The book's `record pq` run had round 1 at 0.1 s. The Part 5 reader ran it three times in the lab
VM and got the same each time: `no answer within 1 s; sent the lockbox again`, the first key at about 1.1 s, `opened
10 of 101`, and an ICMP "port unreachable" from 10.9.0.1. `kernel-raghav` showed the same retry.

**The cause.** Two orders, neither kept. Ira's pouch sent its first letter 1 when it started, and only then waited (up
to 10 s, in steps of 100 ms) for its tunnel address, to listen on port 51821; Raghav's answer and his lockbox could
arrive before she listened. And Raghav's side started a round as soon as it had keys, even keys still in the next
slot, which may not seal yet: in a rerun of `kernel-ira` the first lockbox was held back and sent again after a second.
A third, in the quick fix: once Ira listened from the start, the starting key could arrive in the same 50 ms wait as
her first keys, and she recorded "no keys" as the session it belonged to, so she hashed forward a round early and the
two slots fell out of step (45 letters 1, 19 handshakes in 30 s).

**Fix.** pouch binds the round's socket before its first letter 1, starts a round only under keys in the current slot,
and reads the session again when the starting key arrives. `netns.sh` starts the pings after Ira's first handshake
(pouch drops a packet it has no keys for). In the final runs round 1 came 0.031 s after letter 1, no lockbox was sent
twice in any of the six runs, and the hashed run kept both slots in step.
