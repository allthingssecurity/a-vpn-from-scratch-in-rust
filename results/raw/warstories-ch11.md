# War stories, chapter 11

## The referee was older than the magic cookie

Ubuntu 26.04's `stun-client` (0.97) was the obvious referee for pouch's STUN server. Its first run got no answer at
all, and pouch's server log said why, twenty-one times: "refused 28 bytes from 198.51.100.7:51820: bytes 4 to 7 are not
the magic cookie". The client speaks RFC 3489, the first STUN, where bytes 4 to 19 are all transaction ID and there is
no cookie; it also adds a CHANGE-REQUEST attribute, which is why its question is 28 bytes like pouch's. RFC 8489,
section 12, says a stand-alone server "SHOULD support backwards compatibility with clients using [RFC3489]". pouch's
server now recognises such a question (type 0x0001, a length that matches, no cookie) and answers with MAPPED-ADDRESS
in the clear, 32 bytes. The client then printed `MappedAddress = 198.51.100.7:51820`, the same as pouch's own client.
Its other verdicts ("Independent Filter") are not usable here: they rely on CHANGE-REQUEST, which the server ignores.

## The letter died one gate earlier than the story said

Chapter 10's last scene has Ganpat kaka turning Ira's letter away. The first `first-letter` run counted drops at both
gates: the provider's gate turned away one letter of 176 bytes, Ganpat kaka's turned away none, and his register was
empty. With carrier-grade NAT, the address Ira writes to belongs to the provider's gate; the society's gate never sees
the letter. The chapter tells it that way.

## `kill $!` killed the wrong thing

The `stun` run's filtering test stops Tanvi's STUN server so that Tanvi can send from port 3478 herself. The first
version saved `$!` after starting the server through a shell function (`X tanvi pouch stun-server ... &`) and killed
that. The second send failed with `bind 192.0.2.50:3478: Address already in use`: `$!` was the background subshell,
and the pouch inside it kept running. `netns.sh` now stops every program in the namespace (`ip netns pids`), the way
`down` already did.

## A listener that was still listening

In the first `quick-fix` run, the second hello (from Ekta's Wi-Fi) printed nothing at all on Raghav's side, not even
"listening". `pouch handshake --listen --count 1` waits 3 more seconds after its one answer before it exits, so it
still held 192.168.1.10:51820 when the second listener tried to bind, and that one failed into its log file. The run
now stops the first listener before starting the second.

## Two machines, one transaction ID

With the book's fixed seed, Raghav's box and Kusum's PC sent their questions with the same 12-byte transaction ID,
`b032fee5...`: both asked the seeded source for its first 12 bytes. Harmless in the lab (different sockets), but it
reads like a bug, and a transaction ID is meant to be unique per question. The seeded source now adds the asking
address to the seed, so each machine's IDs differ and still repeat run after run.

## `cargo test -q` hid the lines the chapter quotes

The first full `run.sh` stopped at its second check. `cargo test -q` prints dots, not one `test name ... ok` line per
test, so `grep -q 'rfc5769_ipv4_response ... ok'` found nothing although all nine tests passed. `run.sh` now runs the
command the chapter shows, without `-q`, and keeps the per-test lines.
