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
`cargo build --release`). Each of the four interop modes starts both sides,
pings both ways, fetches Revati's proof (1 MiB) through the tunnel, prints the
referee's `wg show` and pouch's log; pouch stops by itself after 20 s (`FOR=60`
for longer). The two `wggo` modes need wireguard-go, built once in the VM from
the Mac, in the `vpn-book` folder: `sh code/lab/setup.sh wggo`. The steps are
numbered; the chapter names them.

```
# Step 1 (6.7): pouch (Ira) <-> the kernel (Raghav).
sudo sh ch06-transport/netns.sh kernel

# Step 2 (6.7): the other three: roles swapped, then wireguard-go.
sudo sh ch06-transport/netns.sh kernel-reverse    # the kernel (Ira) <-> pouch (Raghav)
sudo sh ch06-transport/netns.sh wggo              # pouch (Ira) <-> wireguard-go (Raghav)
sudo sh ch06-transport/netns.sh wggo-reverse      # wireguard-go (Ira) <-> pouch (Raghav)

# Step 3 (6.8 and 6.11): one ping caught on four cables, then 50 pings and
# three 64 MiB copies in each of three setups. It prints only the six timing
# lines; the four captures are in /tmp/pouch-ch06/hop-*.txt (Ekta's, with
# every byte, is hop-ira-eth0.txt).
sudo sh ch06-transport/netns.sh measure
cat /tmp/pouch-ch06/hop-*.txt

# Step 4 (6.9): Manav copies, holds back and drops; the kernel's own notes
# (at most ten in five seconds: if a line is missing, wait and run it again).
sudo sh ch06-transport/netns.sh manav
sudo dmesg | grep 'invalid nonce' | tail -n 3

# Step 5 (6.10): the same run, Raghav's pouch with the greater-only quick fix.
sudo sh ch06-transport/netns.sh manav --quick-fix-greater-only

sudo sh ch06-transport/netns.sh down
```

`REAL=1` in front of `netns.sh` uses the OS's randomness and the real clock for
pouch's side instead of the book's fixed seed and clock.
