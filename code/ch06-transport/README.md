# Chapter 6: Letters in the pouch

pouch at tag `ch06` (version 0.6.0) carries real packets through the
handshake's keys: `pouch/src/transport.rs` (the type-4 letter: receiver index,
counter, the packet padded to a multiple of 16 and sealed),
`pouch/src/replay.rs` (RFC 6479's ring of bits: 8,128 counters) and the command
`pouch up` (`pouch/src/up_cmd.rs`: TUN, handshake and letters in one tunnel).
Manav's tamperer (`pouch tamper`) now copies, holds back and drops letters on
the way, in both directions.

Referees: the kernel's own self-test of its window (ported into `replay.rs`'s
tests), Python's own seal of the same letter in `byhand.py`, and, in the lab VM,
the Linux kernel's WireGuard and wireguard-go, each in both directions.

- `byhand.py`: every number the chapter works by hand, in its order. Python 3.9
  or newer; `--answers` adds the Your turn answers.
- `netns.sh`: inside the lab VM, as root, from `code/`: three machines on one
  wire, pouch on one side and a referee on the other. Its two private keys are
  chapter 5's TEST KEYS.
- `vm.sh`: every VM run the chapter quotes; `run.sh` calls it.
- `run.sh`: reruns every output into `results/raw/ch06-*.txt` (the Mac as an
  ordinary user, and the lab VM). No sudo on the Mac.

On the Mac, from `code` (no sudo):

```
cargo test -q -p pouch --lib -- transport replay      # the letter and the window
cargo run -q --release --example ch06_transport        # one letter, padding, the windows
cargo run -q --release --example ch06_speed            # what a letter costs
python3 ch06-transport/byhand.py --answers
```

In the lab VM, from `vpn-book/code` (after `git checkout ch06` and
`cargo build --release`). Each mode starts both sides, pings both ways, fetches
Revati's proof (1 MiB) through the tunnel, prints the referee's `wg show` and
pouch's log; pouch stops by itself after 20 s (`FOR=60` for longer):

```
sudo sh ch06-transport/netns.sh kernel            # pouch (Ira) <-> the kernel (Raghav)
sudo sh ch06-transport/netns.sh kernel-reverse    # the kernel (Ira) <-> pouch (Raghav)
sudo sh ch06-transport/netns.sh wggo              # pouch (Ira) <-> wireguard-go (Raghav)
sudo sh ch06-transport/netns.sh wggo-reverse      # wireguard-go (Ira) <-> pouch (Raghav)
sudo sh ch06-transport/netns.sh manav             # Manav copies, holds back, drops
sudo dmesg | grep 'invalid nonce'                 # the kernel refusing his copies
sudo sh ch06-transport/netns.sh manav --quick-fix-greater-only
sudo sh ch06-transport/netns.sh measure           # pings and file copies, timed
sudo sh ch06-transport/netns.sh down
```

wireguard-go comes from `sh code/lab/setup.sh wggo` (run on the Mac, from the
main checkout). `REAL=1` in front of `netns.sh` uses the OS's randomness and the
real clock for pouch's side instead of the book's fixed seed and clock.
