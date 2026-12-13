# War stories, chapter 8

## The kernel was not under load at 60,000 a second

The first kernel run flooded at 60,000 letters 1 a second, like the first pouch runs, and Ira's pouch got letter 2 at
once, with no cookie reply: the run proved nothing about cookies. Manav's tool counted the cookie replies that came
back: about 121,000, a small part of the flood. The kernel decides it is under load when 512 handshake letters wait
in its queue, and with one worker on each of the lab VM's two processors it kept that queue short most of the time; it was under load only
in bursts. At 100,000 a second the queue stays long: in the final run 1,976,591 of 1,999,934 letters got a cookie reply, and Ira's
first letter 1 got one too. Every flood in the chapter now runs at 100,000 a second, so the pouch and kernel runs are
the same flood. Lesson: count what comes back before believing the switch was on.

## Measuring the wrong process

The first CPU figure for Raghav's pouch was negative. `$!` after `ip netns exec c8-raghav pouch ... &` is the process
ID of `ip netns exec`, which hands over to pouch and is gone; `/proc/$!/stat` read a different or missing process.
`netns.sh` now finds pouch with `ip netns pids c8-raghav` and the process name in `/proc/PID/comm`, and reads its CPU
time from `/proc/PID/stat` at the start and the end of the ping window.

## Ira's pouch stopped before her pings did

The first kernel run said 8 of 16 pings answered with cookies on. Ira's pouch had been given `--for 19` (the flood's
20 s less one) while her pings started 3 s into the flood and ran for 16 s, so the last eight found no tunnel. Ira's
pouch now runs 18 s from its own start, which covers the pings, and the flood is the same length as before.

## Refusals before the switch

With cookies on, Raghav's pouch still prints five "refused ... the sealed static key does not open" lines at about
1.5 s, and its tally says 50 X25519 runs refused inside. That is correct, not a leak: pouch counts letters 1 for one
second before it calls itself under load, so the first 50 strangers of the flood are treated like anyone in a quiet
second. The chapter says so (section 8.7: "the 50 in the quiet second before the switch").

## Changing a script while it runs

A rerun of `run.sh` stopped after the VM part with "No such file or directory" for a results file nobody had made
yet. The script was being edited (two new runs added to `vm.sh` and `run.sh`) while the old `run.sh` was still
running; `sh` reads a script as it goes, so it picked up the new `keep` lines, but the VM had run the old `vm.sh`.
Nothing was wrong with the runs; the whole of `run.sh` was run again after the edits, and nothing is edited during
a run now.

## Fewer made-up addresses than it said

The first flood's summary said "from 1,276,686 made-up addresses and ports", which was true, but the last byte of
each address came from byte 0 of a fresh random key, and pouch's keys are clamped for X25519: that byte always has
its lowest three bits zero. So the flood used only 32 of the 254 addresses in 203.0.113.0/24. It did not change the
cookie runs (every letter needed a cookie either way), but it made Raghav's quick fix, a limit per address, look
better than it is. The flood now takes that byte from byte 3, which is not clamped, and prints the number of
addresses as well as of address-and-port pairs.

## Ira's first try, lost

In the final pouch flood with cookies, Ira's try 1 got no answer at all, where earlier test runs had a cookie reply
back within a millisecond. Manav's tool wrote 1,999,986 letters and Raghav's pouch read 1,998,402; the 1,584 others
were dropped on the way or in the socket's waiting room, and the run cannot say which, or whether Ira's was one of
them. The chapter shows the run as it happened (try 2 got the cookie, try 3 the letter 2) rather than rerunning until
the story was tidier; the kernel run and the flood with Ira's address show the one-retry case.
