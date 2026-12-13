# Chapter 13: Tanvi's relay

What is here:

- `byhand.py`: every number the chapter works by hand (the frames and their length bytes, the key check on the
  17-hour clock, the sizes Tanvi sees, the measured ratios, the odds of a loss in a burst, what the quick fix costs
  Tanvi). `python3 byhand.py --answers` adds the "Your turn" answers.
- `netns.sh`: the lab VM's runs. Chapter 12's machines in network namespaces (`c13-*`), with Manav's laptop beside
  Ira's on Ekta's Wi-Fi, and Tanvi's server running STUN (UDP 3478), the meeting point (UDP 3479) and the relay
  (TCP 443 on 192.0.2.50).
- `ira.conf`, `raghav.conf` (chapter 12's) and `tanvi.key` (the relay's key; its public key is
  `cftJolhKq83gqmb872Oczjt1Ed9ewzi7ibrbd5uLNTQ=`): TEST KEYS from the book's fixed seed, never for anything real.
- `vm.sh` and `run.sh`: rerun everything the chapter quotes into `results/raw/ch13-*.txt` (`sh
  code/ch13-relay/run.sh` on the Mac; no `sudo` on the Mac; about 6 minutes).

On the Mac, as an ordinary user, from `code`:

```
# Step 1 (13.2, 13.3): the frames' and the key check's tests (--lib: one block of results)
cargo test --release -p pouch --lib -- relay
# Step 2 (13.3): Tanvi's relay on loopback, and Manav's claim, in two terminals (the relay keeps running until you
# stop it with Ctrl-C in its terminal)
cargo run -q --release -- relay-server --on 127.0.0.1:7704 --key ch13-relay/tanvi.key
cargo run -q --release -- relay-claim --relay 127.0.0.1:7704 --relay-key cftJolhKq83gqmb872Oczjt1Ed9ewzi7ibrbd5uLNTQ= --claim 2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU= --for 2
```

Every other step runs inside the lab VM, in `vpn-book/code` after `git checkout ch13` and
`cargo build --release --bins` (enter the VM with `limactl shell pouch-lab`). Each step builds the lab, runs, and
takes it down again.

```
# Step 3 (13.5): the strict gate; no knock gets through; the tunnel through the relay, a ping, Revati's proof
sudo sh ch13-relay/netns.sh relay
# Step 4 (13.6): Ekta's box drops every UDP letter from the station; the relay over TCP still works
sudo sh ch13-relay/netns.sh noudp
# Step 5 (13.7): the strict gate is fixed while the tunnel runs; the direct way again, and the move off the relay
sudo sh ch13-relay/netns.sh upgrade
# Step 6 (13.8): ordinary gates, direct and then relayed: 20 pings and three iperf3 runs each
sudo sh ch13-relay/netns.sh measure 3
# Step 7 (13.9): a 50 Mbit/s line with 10 ms and 0% or 1% loss each way: TCP inside the tunnel, direct and relayed
sudo sh ch13-relay/netns.sh meltdown 2
# Step 8 (13.4): Manav claims Raghav's key at the relay, and is refused
sudo sh ch13-relay/netns.sh manav
# Step 9 (13.10): Raghav's quick fix, a relay with no key check; Manav's claim again
sudo sh ch13-relay/netns.sh manav no-check
# Step 10 (13.11): the referee on the direct path: chapter 12's kernel run with pouch 0.13
sudo sh ch12-hole-punching/netns.sh kernel-pouch-starts
# To look around yourself: build the lab and leave it up (STRICT: provider), then take it down
sudo sh ch13-relay/netns.sh up provider
sudo sh ch13-relay/netns.sh down
```

The ports a strict gate picks, the TCP ports the relay's clients get, and the throughput change from run to run;
the sizes and the verdicts repeat.
