# Chapter 14: The family mesh

What is here:

- `byhand.py`: every number the chapter works by hand (Raghav's list, the invitation's 86 bytes and 116
  characters, the sealed talk's frames, the approval tags, the pairs the rules leave, the knocks, the photo's trip).
  `python3 byhand.py --answers` adds the "Your turn" answers.
- `rules.txt`: the family's rules, the page of the register that says who may reach whom.
- `photo-folder.py`: the press's photo folder, a tiny web server that takes uploads into one folder.
- `netns.sh`: the lab VM's runs. Chapter 13's machines in network namespaces (`c14-*`), with Kusum's PC and Raghav's
  laptop (the kernel's WireGuard) beside the press's PC, Sudha's phone behind the mobile network's strict gate,
  Revati's laptop behind a strict gate in Pune, and Tanvi's server running STUN (UDP 3478), the relay (TCP 443) and
  the coordination server (TCP 8443) on 192.0.2.50.
- `tanvi.key` (the relay's key, chapter 13's): a TEST KEY from the book's fixed seed, never for anything real. Every
  other key is made by the run itself with `pouch genkey` and the fixed seed.
- `vm.sh` and `run.sh`: rerun everything the chapter quotes into `results/raw/ch14-*.txt` (`sh
  code/ch14-mesh/run.sh` on the Mac; no `sudo` on the Mac; about 4 minutes).

On the Mac, as an ordinary user, from `code`, with `POUCH_SEED=20261213` set for the book's test keys:

```
# Step 1 (14.2 to 14.5): the tests of the invitation, the sealed talk, the approval tags, the rules and the filter
# (--lib: one block of results)
cargo test --release -p pouch --lib -- coord
# Step 2 (14.2, 14.4): the register on loopback. Make three test keys, start Tanvi's server in one terminal, and
# copy the first invitation from its second line (the server keeps running until you stop it with Ctrl-C in its
# terminal)
cargo run -q --release -- genkey tanvi-coord > /tmp/tanvi-coord.key
cargo run -q --release -- genkey press-pc > /tmp/press-pc.key
cargo run -q --release -- genkey sudha-phone > /tmp/sudha-phone.key
cargo run -q --release -- coord-server --on 127.0.0.1:7705 --key /tmp/tanvi-coord.key --rules ch14-mesh/rules.txt --admin-invite press-pc,raghav,10.9.0.2
# then, in a second terminal: the press's PC joins with that invitation, the same invitation is tried a second time
# (refused), the press's PC invites Sudha's phone, the phone joins, and Raghav approves it: first with a wrong
# --expect (any 8 other characters), which pouch refuses, then with the start of the key the phone's join printed.
# Run them in this order: the server draws each connection's fresh challenge and each token from one seeded stream,
# so Sudha's token matches the chapter's only when the same connections came before it
cargo run -q --release -- join FIRST-INVITATION --key /tmp/press-pc.key --save /tmp/press-pc.coord
cargo run -q --release -- join FIRST-INVITATION --key /tmp/sudha-phone.key --save /tmp/x.coord
cargo run -q --release -- invite sudha-phone sudha --coord /tmp/press-pc.coord --key /tmp/press-pc.key
cargo run -q --release -- join SUDHAS-INVITATION --key /tmp/sudha-phone.key --save /tmp/sudha-phone.coord
cargo run -q --release -- approve sudha-phone --coord /tmp/press-pc.coord --key /tmp/press-pc.key --expect Xq7Lm2Pd
cargo run -q --release -- approve sudha-phone --coord /tmp/press-pc.coord --key /tmp/press-pc.key --expect KEY-START
cargo run -q --release -- members --coord /tmp/press-pc.coord --key /tmp/press-pc.key
```

Every other step runs inside the lab VM, in `vpn-book/code` after `git checkout ch14` and
`cargo build --release --bins` (enter the VM with `limactl shell pouch-lab`). Each step builds the lab, runs, and
takes it down again.

```
# Step 3 (14.6 to 14.10): the whole family from invitations alone: joins and approvals, every device up from the
# register, who reaches whom (four pings a pair, twice), each device's own words for how, Sudha's phone and the
# rules, Sudha's photos with sha256, the kernel's WireGuard on Raghav's laptop (wg show), Ira moving to the mobile
# network, and what Tanvi's server holds; then every device's log
sudo sh ch14-mesh/netns.sh mesh
# Step 4 (14.8): Manav runs a coordinator that lists his own key as "revati-tablet"; Ira's pouch checks approvals
sudo sh ch14-mesh/netns.sh manav
# Step 5 (14.8): the same with Raghav's quick fix, no approval check on Ira's side
sudo sh ch14-mesh/netns.sh manav no-approval
# To look around yourself: build the lab and leave it up, then take it down
sudo sh ch14-mesh/netns.sh up
sudo sh ch14-mesh/netns.sh down
```

The outside ports the gates pick, the times and the TCP ports change from run to run; the keys (from the fixed
seed), the invitations, the sizes and the verdicts repeat.
