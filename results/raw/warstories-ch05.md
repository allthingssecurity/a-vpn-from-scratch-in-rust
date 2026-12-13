# War stories, chapter 5

## A step note that changed the handshake hash

While wiring `messages::initiation`, I added `ira.chain.mix_hash(&[])` with the idea that "hashing nothing" would
leave h alone and keep the list of printed steps in line. It does not: h := Hash(h ‖ nothing) is a new print, so
the line, placed after letter 1 was sealed, would have left Ira's h different from Raghav's, and Ira's pouch would
have refused every letter 2 with "Raghav's sealed payload does not open". It was caught on rereading, before the first test run, and removed. The cacophony vector
covers `noise.rs` only; for `messages.rs` the referees are Python's own handshake in `byhand.py` and the kernel.

## The kernel's wg show has no "latest handshake" after first light

First light worked on the first try: the kernel answered with 92 bytes and pouch's empty seal opened. But
`wg show wg0` on the kernel's side printed `transfer: 148 B received, 92 B sent` and no `latest handshake` line. The
cause is not a fault in pouch: as responder the kernel waits for the initiator's first sealed letter before it counts
the handshake. The other direction (the kernel as initiator, pouch answering) shows `latest handshake: 2 seconds ago`.
The chapter shows both.

## netns.sh: "RTNETLINK answers: File exists"

The `reverse` step ran `down` then `up` at once, and `ip link add wire type bridge` found the old cable ends still
there. Chapter 2 had met the same thing (Part 1 reader fix S8); the fix was copied: delete each cable end directly and
wait up to 2 s until they are gone.

## Arguments that never arrived

`netns.sh write --quick-fix-no-mac1` ran a normal handshake: the `write` case called `ira_writes` without passing
"$@" on. The first `run.sh` stopped at its check for the kernel's "Invalid MAC" line, which is what the checks are for.
