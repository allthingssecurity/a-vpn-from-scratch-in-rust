# Chapter 7: Keys that change every two minutes

pouch at tag `ch07` (version 0.7.0) keeps time: `pouch/src/timers.rs` (the
whitepaper's timers, the three key slots: previous, current, next) and
`pouch up` (`pouch/src/up_cmd.rs`) with a third thread that looks at the timers
every 10 ms. A fresh handshake when the keys are 120 s old (or 165 s, if only
letters come in), no key used or kept past 180 s, an empty letter after 10 s of
saying nothing back, letter 1 again after 5 s plus up to 334 ms of jitter, and
giving up after 18 tries. pouch refuses a letter 1 whose clock is more than
600 s ahead of its own (its own rule, for CVE-2021-46873). Manav's tamperer can
drop the first N letters 1 (`--drop-hellos N`). Chapter 6's
`--quick-fix-greater-only` is gone; `--quick-fix-keep-keys` is Raghav's new one.

- `byhand.py`: every number the chapter works by hand, in its order. Python 3.9
  or newer; `--answers` adds the Your turn answers.
- `netns.sh`: inside the lab VM, as root, from `code/`. Its machines are
  namespaces named `c7-ira`, `c7-raghav`, `c7-manav` on a bridge `wire7`, so
  another chapter's lab in the same VM is left alone. Its two private keys are
  chapter 5's TEST KEYS.
- `vm.sh`: every VM run the chapter quotes (about 22 minutes); `run.sh` calls it.
- `run.sh`: reruns every output into `results/raw/ch07-*.txt`. No sudo on the Mac.

On the Mac, from `code` (no sudo):

```
cargo test -q -p pouch --lib -- timers                 # the slots and the timers
cargo run -q --release --example ch07_timers           # the numbers, the slots, the clock
cargo run -q --release --example ch07_speed            # a handshake, a stranger's letter 1
python3 ch07-timers/byhand.py --answers
```

The lab VM needs the parts `vm`, `referee` and `wggo` of `code/lab/setup.sh`
(chapters 2 and 6): `sh code/lab/setup.sh vm referee wggo` on the Mac, once.

## The steps, in the lab VM

Every lab run the chapter quotes, with its exact command. `limactl shell
pouch-lab`, then from `vpn-book/code`. `netns.sh` switches on the kernel's
WireGuard debug messages itself (`modprobe wireguard`, then `module wireguard
+p` in dynamic debug, so even the first run after the VM boots logs), and
keeps its files in `/tmp/pouch-ch07`.

1. Build chapter 7's pouch and examples:
   `git checkout ch07 && cargo build --release --bins --examples`
2. Build chapter 6's pouch beside it, for the wall (the chapter's opening):
   `rm -rf /tmp/ch06 && mkdir /tmp/ch06 && git archive ch06 Cargo.toml Cargo.lock rust-toolchain.toml pouch vendor | tar -x -C /tmp/ch06`
   then `(cd /tmp/ch06 && CARGO_TARGET_DIR=/tmp/pouch-ch06-target cargo build --release -p pouch)`
3. The wall, chapter 6's pouch against the kernel for 200 s:
   `sudo dmesg -C && sudo env POUCH=/tmp/pouch-ch06-target/release/pouch sh ch07-timers/netns.sh wall`
   then the kernel's side: `sudo dmesg | grep 'wireguard: wg0'`
4. pouch against the kernel, 1000 pings (section 7.5). It runs Ekta's
   `tcpdump` itself and asks `wg show wg0` at 60, 125 and 190 s:
   `sudo dmesg -C && sudo sh ch07-timers/netns.sh long-kernel`
   then `sudo dmesg | grep 'wireguard: wg0'`
5. The stolen laptop after step 4 (section 7.6):
   `sudo ./target/release/examples/ch07_thief /tmp/pouch-ch07/laptop-keys.txt /tmp/pouch-ch07/ekta-long.pcap`
6. The other three long runs (section 7.5):
   `sudo sh ch07-timers/netns.sh long-kernel-reverse`,
   `sudo sh ch07-timers/netns.sh long-wggo`,
   `sudo sh ch07-timers/netns.sh long-wggo-reverse`
7. Manav drops Ira's first three letters 1 (section 7.7):
   `sudo sh ch07-timers/netns.sh drop`
8. Manav drops the kernel's first three (section 7.7):
   `sudo dmesg -C && sudo sh ch07-timers/netns.sh drop-kernel`
   then `sudo dmesg | grep 'wireguard: wg0'`
9. Giving up, timers divided by 10 (section 7.7):
   `sudo sh ch07-timers/netns.sh giveup`
10. Keepalives on Ekta's wire (section 7.8):
    `sudo sh ch07-timers/netns.sh quiet`
11. The far clock against the kernel, then against pouch (section 7.11):
    `sudo dmesg -C && sudo sh ch07-timers/netns.sh clock`
    then `sudo dmesg | grep 'wireguard: wg0'`
12. Raghav's quick fix, timers divided by 10 (section 7.12):
    `sudo sh ch07-timers/netns.sh thief`, then
    `sudo sh ch07-timers/netns.sh thief --quick-fix-keep-keys`
13. Clean up: `sudo sh ch07-timers/netns.sh down`

`sudo dmesg -C` empties the kernel's log first, so the `grep` shows only that
run. Each mode clears the lab before it starts, so the steps can run in any
order after step 1.

The `long-*`, `drop`, `quiet` and `clock` runs use the real timers. Only
`giveup` and `thief` divide them by 10 (`--timers-divided-by 10`), and say so in
their log. `REAL=1` in front of `netns.sh` uses the OS's randomness and the real
clock for pouch's side instead of the book's fixed seed and clock.
