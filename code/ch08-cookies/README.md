# Chapter 8: Under a flood (cookies)

pouch at tag `ch08` (version 0.8.0) asks strangers to prove their address
before it does any expensive work. New: `pouch/src/xchacha.rs`
(XChaCha20-Poly1305 through HChaCha20, checked against
draft-irtf-cfrg-xchacha-03) and `pouch/src/cookie.rs` (the cookie: a keyed
BLAKE2s of the sender's IP address and UDP port under a secret changed every
120 s; the 64-byte cookie reply; mac2; "under load"; a limit per address).
`pouch up` (`pouch/src/up_cmd.rs`) is under load when more than 50 letters 1
with a fitting mac1 arrive in one second (`--load-limit N`), and stays so for
a second after; then a letter 1 needs a fitting mac2, or it gets a cookie
reply and nothing else. On Ira's side it keeps a cookie it receives and fills
mac2 on its next try. Flags for the chapter's comparisons: `--no-cookies`,
and Raghav's quick fixes `--quick-fix-rate-limit` and
`--quick-fix-cookie-ip-only`.

- `byhand.py`: every number the chapter works by hand, in its order, with its
  own ChaCha20, HChaCha20 and Poly1305 and Python's BLAKE2s. Python 3.9 or
  newer; `--answers` adds the Your turn answers.
- `netns.sh`: inside the lab VM, as root, from `code/`. Its machines are
  namespaces named `c8-ira`, `c8-raghav`, `c8-manav` on a bridge `wire8`, so
  another chapter's lab in the same VM is left alone. Manav floods through a
  TUN card `flood8` with the example `ch08_flood`. Its two private keys are
  chapter 5's TEST KEYS. Files go to `/tmp/pouch-ch08`.
- `vm.sh`: every VM run the chapter quotes (about 8 minutes); `run.sh` calls it.
- `run.sh`: reruns every output into `results/raw/ch08-*.txt`. No sudo on the Mac.

## The steps on the Mac

From `code` (no sudo):

1. The tests, with the draft's vectors (section 8.4):
   `cargo test -p pouch --lib -- xchacha cookie`
2. The cookie and the cookie reply, worked (sections 8.2 to 8.4):
   `cargo run -q --release --example ch08_cookies`
3. What a stranger's letter 1 costs, without and with cookies (section 8.1):
   `cargo run -q --release --example ch08_speed`
4. The same numbers from Python: `python3 ch08-cookies/byhand.py --answers`

## The steps in the lab VM

The lab VM needs the parts `vm` and `referee` of `code/lab/setup.sh`
(chapter 2): `sh code/lab/setup.sh vm referee`, on the Mac, from the
`vpn-book` folder, once. Then `limactl shell pouch-lab`, and from
`vpn-book/code`. `netns.sh` switches on the kernel's WireGuard debug
messages itself. Each flood is 100,000 letters 1 a second for 20 seconds
(`RATE=` and `SECS=` in front of `netns.sh` change it); while it runs, the
lab VM is busy.

5. Build chapter 8's pouch and examples:
   `git checkout ch08 && cargo build --release --bins --examples`
6. Build chapter 7's pouch beside it, for the wall (the chapter's opening):
   `rm -rf /tmp/ch07 && mkdir /tmp/ch07 && git archive ch07 Cargo.toml Cargo.lock rust-toolchain.toml pouch vendor | tar -x -C /tmp/ch07`
   then `(cd /tmp/ch07 && CARGO_TARGET_DIR=/tmp/pouch-ch07-target cargo build --release -p pouch)`
7. The wall, chapter 7's pouch under the flood:
   `sudo env POUCH=/tmp/pouch-ch07-target/release/pouch sh ch08-cookies/netns.sh wall`
8. pouch 0.8 under the flood, with cookies (section 8.7):
   `sudo sh ch08-cookies/netns.sh flood`
9. The same flood without cookies (section 8.7):
   `sudo sh ch08-cookies/netns.sh flood --no-cookies`
10. The kernel's WireGuard under the flood, pouch as Ira (section 8.8):
    `sudo dmesg -C && sudo sh ch08-cookies/netns.sh kernel`
    then `sudo dmesg | grep 'wireguard: wg0' | grep -v 203.0.113`
11. The kernel as Ira, the flood at pouch (section 8.8):
    `sudo dmesg -C && sudo sh ch08-cookies/netns.sh kernel-reverse`
    then `sudo dmesg | grep 'wireguard: wg0' | grep -v 203.0.113`
12. Manav takes Ira's cookie from Ekta's log (section 8.9). Raghav's pouch is
    told to be under load all the time (`--load-limit 0`), with no flood:
    `sudo sh ch08-cookies/netns.sh steal`
    Ekta's capture stays in `/tmp/pouch-ch08/ekta-steal.pcap`.
13. Raghav's quick fixes (section 8.10): the limit per address, against the
    flood from made-up addresses, then against a flood that carries Ira's
    address, then cookies against that same flood; last, the cookie over the
    address only:
    `sudo sh ch08-cookies/netns.sh flood --quick-fix-rate-limit`, then
    `sudo env FROM=192.0.2.1 sh ch08-cookies/netns.sh flood --quick-fix-rate-limit`, then
    `sudo env FROM=192.0.2.1 sh ch08-cookies/netns.sh flood`, then
    `sudo sh ch08-cookies/netns.sh steal --quick-fix-cookie-ip-only`
14. Ira's address changes (section 8.11), pouch as Raghav, then the kernel:
    `sudo sh ch08-cookies/netns.sh move`, then
    `sudo sh ch08-cookies/netns.sh move-kernel`
15. Clean up: `sudo sh ch08-cookies/netns.sh down`

The kernel's debug log keeps about ten lines every 5 seconds, so wait a few
seconds between steps whose `dmesg` you read. `REAL=1` in front of
`netns.sh` uses the OS's randomness and the real clock for pouch's side
instead of the book's fixed seed and clock.
