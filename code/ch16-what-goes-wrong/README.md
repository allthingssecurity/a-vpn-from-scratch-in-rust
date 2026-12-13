# Chapter 16: What goes wrong, and the close

What can still go wrong with a tunnel whose locks hold. TunnelVision (CVE-2024-3661): a DHCP server on the station
Wi-Fi (Manav's, busybox's `udhcpd`) adds a route with option 121 that is more specific than the tunnel's, and Ira's
traffic to one address leaves around the tunnel; then a firewall (a kill switch) and a network namespace, the two
fixes the lab tried. Manav's fuzzer (`pouch/examples/ch16_fuzz.rs`), sixteen million changed inputs into every
parser where bytes from outside come in, and the study's checks as tests (`pouch/tests/ch16_study.rs`).

Files: `byhand.py` (every number by hand), `netns.sh` (the lab VM runs, namespaces `c16-*`), `option121.py`
(option 121's bytes from a capture), `vm.sh` (all of them, for `run.sh`), `run.sh` (everything the chapter quotes,
into `results/raw/ch16-*.txt`).

Everything below runs from the `vpn-book` folder after `git checkout ch16`. The keys are chapter 9's TEST keys from
the book's fixed seed: never use them for anything real.

# Step 1 (16.5): the study's mistakes, checked against pouch (the Mac)

    cd code
    cargo test --release -p pouch --test ch16_study

# Step 2 (16.7): Manav's fuzzer, a million changed inputs per door (the Mac, about 25 s, from code/)

    cargo run --release --example ch16_fuzz -- 1000000

# Step 3 (16.3, 16.4): TunnelVision in the lab VM

In the lab VM (`limactl shell pouch-lab`), in `code/` of the checkout, after `cargo build --release`. Each run takes
about 15 seconds and removes its namespaces at the end:

    sudo sh ch16-what-goes-wrong/netns.sh leak ekta    # Ekta's router hands out the address: no leak
    sudo sh ch16-what-goes-wrong/netns.sh leak rogue     # Manav's DHCP server, with option 121
    sudo sh ch16-what-goes-wrong/netns.sh leak-wg-quick  # the same with the kernel's WireGuard and wg-quick
    sudo sh ch16-what-goes-wrong/netns.sh killswitch     # Manav's server, and a firewall on Ira's laptop
    sudo sh ch16-what-goes-wrong/netns.sh netns          # Manav's server, the Wi-Fi card in its own namespace

`sudo` because namespaces, TUN devices, DHCP, nftables and tcpdump need the administrator inside the VM.

# Step 4 (16.12): the whole of pouch, counted (the Mac, from code/)

    cd pouch
    wc -l src/*.rs
    cat src/*.rs | grep -v -E '^[[:space:]]*(//|$)' | wc -l
    ls src/*.rs | grep -v x25519 | xargs cat | grep -v -E '^[[:space:]]*(//|$)' | wc -l
    cargo test --release -p pouch

The second and third lines count the lines that are not blank and not only a `//` comment, first in every file, then
leaving out `x25519.rs`, the one file copied from another book. The last line runs all of pouch's tests: eight
groups, two of them empty.

# Everything at once

    sh code/ch16-what-goes-wrong/run.sh

It runs steps 1, 2 and 4 on the Mac, step 3 in the lab VM through `code/lab/linux-box.sh run`, and checks every
verdict the chapter quotes.
