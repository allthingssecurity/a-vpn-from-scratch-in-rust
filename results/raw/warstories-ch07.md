# War stories, chapter 7

## Two readers in one lab VM

The first short run of `netns.sh` lost lines it should not have: in `drop`, Manav's tamperer died and the kernel
never answered try 4; in `giveup`, pouch's log had a hole between 4.7 s and 12.5 s; a rerun failed with
"Error: ipv4: Address already assigned". Nothing in pouch was wrong. Another reader was using the same lab VM at
the same time, running chapter 4's tunnel in namespaces also called `ira` and `raghav`, and each script's `down`
step deleted the other's namespaces and `pkill`ed the other's pouch. The fix is in `netns.sh`: its namespaces are
`c7-ira`, `c7-raghav`, `c7-manav`, its bridge `wire7`, its wireguard-go interface `wg7`, its pouch is a copy under
its own log folder, and `down` kills only processes inside its own namespaces. Lesson: a shared VM needs names
nobody else would pick. The kernel's log cannot be renamed: the other lab's kernel WireGuard wrote its own
`wireguard: wg0` lines into the same `dmesg`, so the saved kernel logs (`ch07-wall.txt`, `ch07-long-kernel.txt`,
`ch07-drop-kernel.txt`, `ch07-clock.txt`) keep only the lines for our own peer number, and say so.

## A fixed clock against a real one

The book's runs give pouch a fixed clock (`POUCH_NOW`, 2026-12-13 00:00:00 UTC) so its letters 1 are the same on
every run. The first version of the future-clock check compared a letter's clock with that fixed clock, so every
honest letter 1 from the kernel, written with the real time eight hours later, looked eight hours ahead and was
refused. The check now always uses the machine's real clock; `POUCH_NOW` only sets the clock pouch writes.

## Sixteen pings after the end

The first 200-second run against the kernel reported 1000 pings sent and 984 answered. The rekey was not to blame:
pouch's own tally said it sealed 984 pings and opened 984 replies. `ping -i 0.2 -c 1000` took 207.8 s, not 200 s
(each wait is a little longer than asked), and pouch was told to stop after 205 s, so the last sixteen pings found
no tunnel. The long runs now give pouch 215 s and print the time of every unanswered ping: none, in all four.

## A wipe printed before it happened

The first slot timeline in `ch07_timers` printed "wipes A" before the handshake at 120 s, because the loop ran the
wipe for the next key's start instead of at 180 s. Python's copy, written separately in `byhand.py`, printed the
right order, and the line-by-line comparison in `run.sh` caught the difference.
