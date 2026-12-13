# Chapter 3: Sealing the pouch (ChaCha20-Poly1305)

pouch at tag `ch03` (version 0.3.0) has ChaCha20 (`pouch/src/chacha20.rs`),
Poly1305 (`pouch/src/poly1305.rs`) and the ChaCha20-Poly1305 seal with the
protocol's counter nonce and a constant-time tag compare (`pouch/src/aead.rs`),
all from scratch, checked against every test vector in RFC 8439
(`pouch/tests/rfc8439.rs`, 30 tests). `pouch tunnel` takes two typed keys,
`--seal-key` and `--open-key` (64 hex digits each), and then seals every packet
it carries and refuses any card whose seal does not fit.

- `byhand.py`: every number the chapter works by hand, in its order, with its
  own small ChaCha20 and Poly1305 (`--answers` adds the Your turn answers).
- `netns.sh`: inside the lab VM, as root, from `code/`: chapter 2's three
  machines, and the sealed tunnel between ira and raghav (`NAKED=1` for the
  naked one). Its two keys are TEST KEYS made from the book's fixed seed.
- `vm.sh`: every VM run the chapter quotes; `run.sh` calls it.
- `run.sh`: reruns every output into `results/raw/ch03-*.txt` (the Mac as an
  ordinary user, and the lab VM). No sudo on the Mac.

On the Mac, from `code` (no sudo):

```
cargo test -q -p pouch --test rfc8439          # all 30 RFC 8439 vectors
cargo run -q --release --example ch03_seal     # Manav's v1, Ekta's XOR, the seal
cargo run -q --release --example ch03_speed    # seal and open, MB/s
```

In the lab VM, from `vpn-book/code` (after `cargo build --release`):

```
sudo sh ch03-seal/netns.sh up
sudo ip netns exec ira ping -c 3 10.9.0.2
sudo ip netns exec ira tcpdump -n -X -i eth0 udp port 7701      # Ekta's view
sudo env IRA_PEER=192.0.2.3:7702 sh ch03-seal/netns.sh up       # Ira's cards via Manav
sudo ip netns exec manav ./target/release/pouch tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 --set 44=4d
sudo sh ch03-seal/netns.sh down
```
