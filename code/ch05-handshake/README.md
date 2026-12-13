# Chapter 5: The handshake

pouch at tag `ch05` (version 0.5.0) has the protocol's handshake, built from
scratch: the Noise IKpsk2 recipe (`pouch/src/noise.rs`: the chaining key, the
handshake hash, the four key agreements and the extra lock slot, left at zeros),
the 148-byte initiation and the 92-byte response with their indices and mac1
(`pouch/src/messages.rs`), keys written as `wg` writes them (`pouch/src/keys.rs`)
and the command `pouch handshake` (`pouch/src/handshake_cmd.rs`). X25519 is
`pouch/src/x25519.rs`, copied unchanged (`pouch/NOTE.md`).

Referees: RFC 7748's X25519 vectors (section 5.2 and 6.1, in `x25519.rs`), the
published Noise vector for `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` (cacophony at
commit `8ee9d41`, in `pouch/tests/noise.rs`), Homebrew's `wg pubkey` on the Mac,
and the Linux kernel's WireGuard in the lab VM, in both directions.

- `byhand.py`: every number the chapter works by hand, in its order, and the
  whole handshake again in Python (X25519 and ChaCha20-Poly1305 from the RFCs'
  text, BLAKE2s and HMAC from Python's own `hashlib` and `hmac`). Python 3.9 or
  newer; `--answers` adds the Your turn answers.
- `netns.sh`: inside the lab VM, as root, from `code/`: three machines on one
  wire, the kernel's `wg0` as the other side, and pouch. Its two private keys
  are TEST KEYS made from the book's fixed seed.
- `vm.sh`: every VM run the chapter quotes; `run.sh` calls it.
- `run.sh`: reruns every output into `results/raw/ch05-*.txt` (the Mac as an
  ordinary user, and the lab VM). No sudo on the Mac.

On the Mac, from `code` (no sudo):

```
cargo test -q -p pouch --test noise                    # the Noise vector
cargo test -q -p pouch --lib x25519                    # RFC 7748
cargo run -q --release --example ch05_handshake        # both letters, byte by byte
cargo run -q --release --example ch05_speed            # what a handshake costs
POUCH_SEED=20261213 ./target/release/pouch genkey ira | ./target/release/pouch pubkey
POUCH_SEED=20261213 ./target/release/pouch genkey ira | wg pubkey   # the same
python3 ch05-handshake/byhand.py --answers
```

In the lab VM, from `vpn-book/code` (after `git checkout ch05` and
`cargo build --release`):

```
sudo sh ch05-handshake/netns.sh first-light       # pouch writes, the kernel answers
sudo ip netns exec raghav wg show wg0             # the kernel's view
# Ekta's view, in this order ("first-light" is "up" then "write"; "up" first
# clears the machines, so tcpdump must start after it):
sudo sh ch05-handshake/netns.sh up                # 1. the machines and wg0
sudo ip netns exec ira tcpdump -n -X -i eth0 udp port 51820   # 2. in a second shell
sudo sh ch05-handshake/netns.sh write             # 3. back in the first: pouch writes letter 1
sudo sh ch05-handshake/netns.sh manav             # a copy of letter 1, posted again
sudo dmesg | grep wg0                             # what the kernel noted
sudo sh ch05-handshake/netns.sh no-mac1           # Raghav's quick fix
sudo sh ch05-handshake/netns.sh reverse           # the kernel writes, pouch answers
sudo ip netns exec ira wg show wg0
sudo sh ch05-handshake/netns.sh timing            # 21 handshakes, timed
sudo sh ch05-handshake/netns.sh down
```

`REAL=1` in front of `netns.sh` uses the OS's randomness and the real clock for
pouch's side instead of the book's fixed seed and clock.
