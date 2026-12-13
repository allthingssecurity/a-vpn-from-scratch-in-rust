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
`cargo build --release`). `netns.sh` turns on the kernel's debug notes, so
`sudo dmesg | grep wg0` shows what the kernel did with each letter; the newest
lines are at the end. The kernel writes at most ten such notes in five seconds
(`net_ratelimit: N callbacks suppressed` when it skips some), so leave a few
seconds between steps; if a line is missing, run the step again. The steps are
numbered; the chapter names them.

```
# Step 1 (5.10): first light: pouch writes, the kernel answers.
sudo sh ch05-handshake/netns.sh first-light
sudo ip netns exec raghav wg show wg0             # the kernel's view
sudo dmesg | grep wg0 | tail                      # the kernel's own notes

# Step 2 (5.10): Ekta's view of first light, in this order ("first-light" is
# "up" then "write"; "up" clears the machines, so tcpdump starts after it):
sudo sh ch05-handshake/netns.sh up
sudo ip netns exec ira tcpdump -n -tt -X -i eth0 udp port 51820   # second shell
sudo sh ch05-handshake/netns.sh write             # back in the first

# Step 3 (5.11): one handshake, timed on both cables.
sudo sh ch05-handshake/netns.sh up
sudo ip netns exec ira tcpdump -n -tt -c 2 -i eth0 udp port 51820      # second shell
sudo ip netns exec raghav tcpdump -n -tt -c 2 -i eth0 udp port 51820   # third shell
sudo sh ch05-handshake/netns.sh write

# Step 4 (5.12): the kernel writes, pouch answers. The ping in it gets no
# reply (100% packet loss): pouch 0.5 cannot open a sealed letter yet.
sudo sh ch05-handshake/netns.sh reverse
sudo ip netns exec ira wg show wg0                # latest handshake

# Step 5 (5.13): Manav posts first light's letter 1 again. It needs the
# kernel that answered it, so first light comes first, then the copy.
sudo sh ch05-handshake/netns.sh first-light
sudo ip netns exec raghav wg show wg0 transfer    # 148 and 92
sudo sh ch05-handshake/netns.sh manav
sudo ip netns exec raghav wg show wg0 transfer    # still 148 and 92
sudo dmesg | grep wg0 | tail                      # Invalid handshake initiation

# Step 6 (5.14): Raghav's quick fix, letter 1 without mac1.
sudo sh ch05-handshake/netns.sh no-mac1
sudo dmesg | grep wg0 | tail                      # Invalid MAC of handshake

# Step 7 (5.15): 21 handshakes, timed.
sudo sh ch05-handshake/netns.sh timing

sudo sh ch05-handshake/netns.sh down
```

`REAL=1` in front of `netns.sh` uses the OS's randomness and the real clock for
pouch's side instead of the book's fixed seed and clock.
