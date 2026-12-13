# Chapter 11: Ganpat kaka's register (NAT)

What is here:

- `byhand.py`: every number the chapter works by hand (address ranges, the register's lifetimes, a STUN question
  and answer byte for byte, the XOR, the toy CRC and the real FINGERPRINT). `python3 byhand.py --answers` adds the
  "Your turn" answers.
- `netns.sh`: the lab VM's runs. Eight machines in network namespaces (`c11-*`): Raghav's box and Kusum's PC behind
  Ganpat kaka's gate, the gate behind the provider's gate (the shared address space, 100.64.0.0/10), Tanvi's server
  with two addresses, and Ira behind Ekta's Wi-Fi box. Every gate is nftables `masquerade`; `--strict` makes Ganpat
  kaka's `masquerade random`.
- `vm.sh` and `run.sh`: rerun everything the chapter quotes into `results/raw/ch11-*.txt` (`sh code/ch11-nat/run.sh`
  on the Mac; no `sudo` on the Mac; about 5 minutes, most of it the `lifetime` run).

On the Mac, as an ordinary user, from `code`:

```
# Step 1 (11.10): stun.rs's tests, with RFC 5769's test messages (--lib: one block of results)
cargo test --release -p pouch --lib stun
# Step 2 (11.11): one question over 127.0.0.1, no gate on the way (two shells; the server keeps running until you
# stop it with Ctrl-C in its shell)
cargo run -q --release -- stun-server --on 127.0.0.1:7703
cargo run -q --release -- stun --server 127.0.0.1:7703 --on 127.0.0.1:7701
```

Every other step runs inside the lab VM, in `vpn-book/code` after `git checkout ch11` and
`cargo build --release --bins` (enter the VM with `limactl shell pouch-lab`). nftables and conntrack came with the lab
VM (`sh code/lab/setup.sh vm` installs them; on your own Ubuntu or Debian machine, `sudo apt install nftables
conntrack`). Each step builds the lab, runs, and takes it down again.

```
# Step 3 (11.3): one question out from Raghav's box and Kusum's PC; both registers
sudo sh ch11-nat/netns.sh register
# Step 4 (11.4): how long a register line lasts: one question, then three (about 3 minutes)
sudo sh ch11-nat/netns.sh lifetime
# Step 5 (11.5): Ira's hello to the press's outside address, and who turned it away
sudo sh ch11-nat/netns.sh first-letter
# Step 6 (11.6): Raghav's quick fix, a forwarded port at Ganpat kaka's gate
sudo sh ch11-nat/netns.sh quick-fix
# Step 7 (11.11 and 11.12): STUN from Raghav's box and from Ira, two servers compared; then Tanvi writes back
sudo sh ch11-nat/netns.sh stun
# Step 8 (11.12): the same with Ganpat kaka's gate strict (masquerade random)
sudo sh ch11-nat/netns.sh stun --strict
# Step 9 (11.11): the referee, Ubuntu's stun-client, against our server (optional)
sudo apt install stun-client
sudo sh ch11-nat/netns.sh referee
# Step 10 (11.13): the wall: both know their outside address; each one's first letter
sudo sh ch11-nat/netns.sh wall
# To look around yourself: build the lab and leave it up, then take it down
sudo sh ch11-nat/netns.sh up
sudo ip netns exec c11-gate conntrack -L -p udp   # empty (0 flow entries) until a machine sends something
sudo sh ch11-nat/netns.sh down
```

The ports that a gate picks for a second machine (Kusum's PC) and every port in `--strict` mode are chosen by the
kernel and change from run to run; everything else repeats.
