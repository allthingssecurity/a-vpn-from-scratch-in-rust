# Chapter 15: A lock for 2040 (post-quantum)

The extra lock slot, filled every two minutes with a fresh secret from ML-KEM-768, the vendored `bedrock` used as a
box (`pouch/src/pqpsk.rs`). Two letters a round, sent to port 51821 between the tunnel addresses, so they travel
inside the tunnel: `pouch up --pq offer|answer` does it inside pouch, and `pouch pq-psk` does it as a companion
process beside the Linux kernel's WireGuard, putting each key in with `wg set wg0 peer ... preshared-key /dev/stdin`.
`pouch pretend-quantum` is Manav with a pretend quantum computer: Ekta's recording plus every private key.

Files: `byhand.py` (every number by hand), `netns.sh` (the lab VM runs, namespaces `c15-*`), `vm.sh` (all of them,
for `run.sh`), `run.sh` (everything the chapter quotes, into `results/raw/ch15-*.txt`).

Everything below runs from the `vpn-book` folder after `git checkout ch15`. All keys are TEST keys from the book's
fixed seed: never use them for anything real.

# Step 1 (15.4): NIST's ML-KEM test files, and the vendored module checked against them (the Mac)

    sh code/lab/setup.sh acvp
    cd code && cargo test --release -p bedrock --test mlkem_acvp
    cargo test --release -p pouch --lib -- pqpsk

The first test prints `2 passed` (it checks 75 and 165 cases, and fails if NIST's files are missing); pouch's own
round tests print `7 passed`.

# Step 2 (15.5): one exchange on loopback, no tunnel, keys printed only (the Mac, two terminals, from code/)

The book's fixed seed goes in front of each `pouch` line that makes keys or lockboxes, in both terminals (a second
terminal is a fresh shell, so an `export` in the first does not reach it):

    cargo build --release
    POUCH_SEED=20261213 ./target/release/pouch genkey ira >ira.key
    POUCH_SEED=20261213 ./target/release/pouch genkey raghav >raghav.key
    # first terminal (Ira's side)
    POUCH_SEED=20261213 ./target/release/pouch pq-psk --answer --on 127.0.0.1:7700 --peer 127.0.0.1:7701 \
      --key ira.key --peer-key "$(./target/release/pouch pubkey <raghav.key)" --rounds 2
    # second terminal (Raghav's side), from code/ too
    POUCH_SEED=20261213 ./target/release/pouch pq-psk --offer --on 127.0.0.1:7701 --peer 127.0.0.1:7700 \
      --key raghav.key --peer-key "$(./target/release/pouch pubkey <ira.key)" --every 5 --rounds 2

Both print `33480740` for round 1 and, five seconds later, `bac2571b` for round 2.

# Step 3 (15.2, 15.6, 15.8): Ekta's recordings and Manav's pretend quantum computer (the lab VM)

In the lab VM (`limactl shell pouch-lab`), in `code/` of the checkout, after `cargo build --release`. Each run takes
about 35 s, every timer 12 times faster (a rekey every 10 s):

    sudo sh ch15-post-quantum/netns.sh record plain        # chapter 14's pouch: an empty slot
    sudo sh ch15-post-quantum/netns.sh record quick-typed  # one key typed into both; then it leaks
    sudo sh ch15-post-quantum/netns.sh record pq           # the slot filled from ML-KEM every round
    sudo sh ch15-post-quantum/netns.sh record quick-hash   # Raghav's quick fix: hashed forward, no KEM

Each run ends with `pouch pretend-quantum --record ekta.pcap --oracle ira-oracle.txt --oracle raghav-oracle.txt`.

# Step 4 (15.7): the kernel's WireGuard with its slot filled every two minutes (the lab VM, real timers, 250 s each)

    sudo sh ch15-post-quantum/netns.sh kernel-ira      # Ira: the kernel + pouch pq-psk; Raghav: pouch up --pq offer
    sudo sh ch15-post-quantum/netns.sh kernel-raghav   # Raghav: the kernel + pouch pq-psk; Ira: pouch up --pq answer

Each prints `wg show wg0` at 5 s, 130 s and the end, the companion's log, pouch's rounds and handshakes, and the
pings. `kernel-ira` ends by putting a wrong key in the kernel's slot while Raghav's pouch still runs, and prints
pouch's answer and the kernel's refusal (`sudo dmesg | grep wg0`).

# Step 5: the costs (the Mac)

    cargo run --release --example ch15_speed
