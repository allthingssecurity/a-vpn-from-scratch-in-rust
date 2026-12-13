# War stories, chapter 9

## wg-quick could not read its own file

The first runs with the kernel's WireGuard as a peer gave 0 of 60 pings. The script's log had the reason on its
second line: `/usr/bin/wg-quick: line 40: .../ch09-roaming/ira.conf: Permission denied`, as root. Ubuntu confines
`wg` and `wg-quick` with AppArmor (the lab probe's trap, chapter 2), and the profile lets them read config files
under `/etc/wireguard` but nothing in a home folder. So `wg-quick strip` printed nothing, `wg setconf` set nothing,
and the kernel's card had no peer. `netns.sh` now copies each file to `/etc/wireguard/c9-NAME.conf` (mode 600, names
nobody else picks) and points `wg-quick` there; `down` removes the copies. Lesson: read the second line of a failed
referee run before the last one.

## Ira ran Raghav's file

In the first routing run Ira's pings to 10.9.0.2 were answered at once, and Manav's forged pings
were lost.
Ira's pouch log began "Raghav: peer Ira". The script's `pouch_up` function set a variable called `conf`, and in POSIX
`sh` a function's variables are the caller's: starting Raghav's pouch overwrote the `conf` the routing mode had set
for Ira, so Ira's pouch read `raghav.conf`, gave her card 10.9.0.2, and her "pings to Raghav" were answered by her own
laptop. The function's variables now start with `_`. The evidence was in the first line of each log, which every run
now prints.

## A quick fix that looked harmless

Raghav's `--quick-fix-roam-any` was first tested with Ira pinging Raghav's box: 30 of 30 answered, as if nothing were
wrong, while Raghav's log showed the endpoint jumping to Manav and back ten times a second. The reason: every ping
from Ira is itself a letter naming her keys, so it moved the endpoint back to her a microsecond before Raghav's box
sealed the reply. A hijack shows only on letters Raghav's box sends on its own. The run now has Raghav's box ping Ira
five times a second while Manav posts junk ten times a second: 10 of 50 answered, 39 sealed letters delivered to
Manav. With the real rule, the same run gives 50 of 50.

## Last run's lines in the kernel's log

The kernel run of the inside check printed five "unallowed src IP" lines, two "from peer 5" and three "from peer 14".
Peer numbers count up for the VM's whole uptime; peer 5 was Manav's key in an earlier test run, still in `dmesg`.
`netns.sh routing-kernel` now counts the log's lines before it starts and prints only the lines after them.

## 1.4 million letters in five seconds

The route-loop run was expected to stop quietly. It did not: with "everything into pouch0", pouch's own sealed letters
came back to it through its own card and were sealed and sent again. The tally after the
5-second run said 1,415,511 letters sent in the run the book quotes (1.41 to 1.46 million over three runs), none of which left the laptop (Ekta's capture has only the
handshake, sent before the route changed). The run is capped at 5 s for that reason.
