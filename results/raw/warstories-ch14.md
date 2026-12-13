# War stories, chapter 14 (the family mesh)

## 1. Ira moved, and Revati's pings went nowhere

**What happened.** The first run that moved Ira's laptop from the station Wi-Fi to the mobile network showed the
register updating, the press and Kusum's PC moving to IPv6, and then `ira-laptop -> revati-laptop 0 of 4 back`.
Before the move the same pair was 4 of 4, through Tanvi's relay.

**Evidence.** Ira's log had the knocks and the new candidates, and the sealed pings for Revati going to the relay's
stand-in address; Tanvi's relay log had nothing from Ira after the move.

**Cause.** Chapter 13's relay client opens its TCP connection once, at start. After the move, the laptop's old
address (172.16.5.10) was gone, and the connection with it; writes into it went nowhere and no error came back for
seconds.

**Fix.** `relay_cmd::Link` gained `reconnect()`: it opens a new connection and proves the key again. `pouch up`
calls it after every move (the `relink` flag), from the thread that talks to the register. After the fix:
4 of 4.

## 2. The talk with the register timed out after the move

**What happened.** Right after the move, Ira's log said `the coordination server: Resource temporarily unavailable
(os error 11)`.

**Cause.** The same as story 1, for the register's TCP connection: the pull in flight waited on a connection whose
address had gone, and the 4-second read timeout ended it with `EAGAIN`.

**Fix.** A move now sets `reconnect`, and the register thread opens a new talk at once after the timeout (the
"opened the talk with the coordination server again" line). The 4 seconds stayed: they are the price of noticing.

## 3. After the move Ira's side stayed on the relay

**What happened.** In the first full `run.sh`, after the move the press and Kusum's PC said `ira-laptop: direct,
IPv6`, but Ira's own log said `press-pc: 15 knocks, none answered: relayed ... (the IPv6 knocks got no answer)`.
Pings still came back (one way direct, the other relayed), so the run's checks passed.

**Cause.** Ira started knocking the moment she noticed the move (36.1 s), but her report reached the register only
after the new talk opened (40.7 s), when her three seconds of knocks were already over. The press's IPv6 wall turns
away a knock from an address the press has not written to, so all of Ira's knocks died there; the press's knocks,
four seconds later, met no knocks of Ira's to answer to.

**Fix.** After a move pouch knocks only once its report has been accepted (`knock_after_report`), so both sides
knock in the same moment, as chapter 12 needs.

## 4. `wg setconf wg0 /dev/stdin < file` was refused: "fopen: Permission denied"

**What happened.** The first `pouch conf --wg` run saved the config to `/tmp` and redirected it into `wg`; `wg` failed
and, under `set -e`, took the whole run down.

**Cause.** Ubuntu 26.04's AppArmor profile for `wg` does not allow reading files under `/tmp`; a redirect hands it
the file itself. A pipe is allowed.

**Fix.** `pouch conf --wg ... | tee saved-copy | wg setconf wg0 /dev/stdin`.

## 5. Every photo upload took a second

**What happened.** `curl -T` of 3 MB to the photo folder took about 1.0 s each, where the tunnel moves that in
milliseconds.

**Cause.** curl sends `Expect: 100-continue` for an upload and waits up to a second for the server's go-ahead; the
little Python server never sends one.

**Fix.** `curl -H 'Expect:'`; each photo then took 0.013 to 0.019 s.

## 6. The first STUN answer was "from a stranger"

**What happened.** With the tunnel's socket on `[::]:51820`, pouch asked STUN and ignored the answer.

**Cause.** On a dual-stack socket Linux reports an IPv4 sender as `::ffff:192.0.2.50`, which does not equal
`192.0.2.50`.

**Fix.** `recv_batch` and `punch_cmd::ask` turn mapped addresses back into IPv4 (`to_canonical`).
