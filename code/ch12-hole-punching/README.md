# Chapter 12: Hole punching

What is here:

- `byhand.py`: every number the chapter works by hand (the knock's size and its trip, the meeting point's two lines,
  the register's lifetimes against PersistentKeepalive, what a wave costs a day, the birthday odds of guessing a
  strict gate's ports, the IPv6 sizes). `python3 byhand.py --answers` adds the "Your turn" answers.
- `netns.sh`: the lab VM's runs. Chapter 11's eight machines in network namespaces (`c12-*`): Raghav's box and Kusum's
  PC behind Ganpat kaka's gate, the gate behind the provider's gate, Tanvi's server (STUN on both addresses, the
  meeting point on 192.0.2.50 port 3479), and Ira behind Ekta's Wi-Fi box; every machine also has an IPv6 address,
  and Ganpat kaka's gate and Ekta's box keep a stateful IPv6 wall.
- `ira.conf`, `ira-keepalive.conf` (PersistentKeepalive = 25), `ira-every-second.conf` (Raghav's quick fix, 1) and
  `raghav.conf`: TEST KEYS from the book's fixed seed, never for anything real.
- `vm.sh` and `run.sh`: rerun everything the chapter quotes into `results/raw/ch12-*.txt` (`sh
  code/ch12-hole-punching/run.sh` on the Mac; no `sudo` on the Mac; about 13 minutes, most of it the `door` runs).

On the Mac, as an ordinary user, from `code`:

```
# Step 1 (12.3, 12.6): the meeting point's and the knocks' tests, and PersistentKeepalive's (--lib: one block of
# results)
cargo test --release -p pouch --lib -- punch persistent
# Step 2 (12.6): what pouch reads in a config file with PersistentKeepalive
cargo run -q --release -- conf ch12-hole-punching/ira-keepalive.conf --strip
```

Every other step runs inside the lab VM, in `vpn-book/code` after `git checkout ch12` and
`cargo build --release --bins` (enter the VM with `limactl shell pouch-lab`). Each step builds the lab, runs, and
takes it down again.

```
# Step 3 (12.4): STUN, the meeting point, fifteen knocks each way; the registers after
sudo sh ch12-hole-punching/netns.sh punch
# Step 4 (12.5): the same inside pouch up, then the tunnel and a ping through the hole
sudo sh ch12-hole-punching/netns.sh tunnel
# Step 5 (12.6): the door closes: a ping, 140 s of quiet, a ping (about 3 minutes)
sudo sh ch12-hole-punching/netns.sh door ira.conf 140
# Step 6 (12.6): the same with PersistentKeepalive = 25 (about 3 minutes)
sudo sh ch12-hole-punching/netns.sh door ira-keepalive.conf 140
# Step 7 (12.7): the kernel's WireGuard as Raghav's box, with persistent-keepalive 25; it starts (about 80 s)
sudo sh ch12-hole-punching/netns.sh kernel
# Step 8 (12.7): the kernel again, its port punched by pouch punch; Ira's pouch starts
sudo sh ch12-hole-punching/netns.sh kernel-pouch-starts
# Step 9 (12.8): Raghav's quick fix, one knock each: 1 s apart, then 35 s apart
sudo sh ch12-hole-punching/netns.sh one-punch 1
sudo sh ch12-hole-punching/netns.sh one-punch 35
# Step 10 (12.8): Raghav's other quick fix, PersistentKeepalive = 1, with 60 s of quiet
sudo sh ch12-hole-punching/netns.sh door ira-every-second.conf 60
# Step 11 (12.9): the provider's gate strict (masquerade random): STUN says so, and no knock gets in
sudo sh ch12-hole-punching/netns.sh punch provider
# Step 12 (12.9): the success matrix, every pair of gates, three times each
sudo sh ch12-hole-punching/netns.sh matrix 3
# Step 13 (12.10): IPv6: no rewriting, a wall that still needs a knock
sudo sh ch12-hole-punching/netns.sh ipv6
# To look around yourself: build the lab and leave it up (STRICT: provider or both), then take it down
sudo sh ch12-hole-punching/netns.sh up
sudo ip netns exec c12-gate conntrack -L -p udp
sudo sh ch12-hole-punching/netns.sh down
```

The ports a strict gate picks change from run to run, and so do the times in the logs by a few milliseconds;
everything else repeats.
