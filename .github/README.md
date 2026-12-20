# A VPN from Scratch in Rust: the code

This is the code for the book **[A VPN from Scratch in Rust](https://leanpub.com/vpnfromscratchinrust)**. The book starts on a railway platform: Ira opens her
laptop on the station Wi-Fi, and everyone on the path can read what she sends home. On the way to a tunnel she can
trust, the book builds `pouch`, a small VPN written from scratch that speaks the WireGuard protocol byte for byte: a
packet inside a packet, a network card made of software (TUN), ChaCha20-Poly1305, BLAKE2s and HMAC, the Noise IKpsk2
handshake with X25519, transport letters with a replay window, timers and rekeying, cookies under a flood, roaming,
routing and configuration files, speed work, NAT and STUN, hole punching, a TCP relay, a family mesh with a small
coordination server, and a post-quantum pre-shared key from ML-KEM-768. Every chapter also shows real failures
(a restart that repeats a keystream, a copied letter, a stolen laptop's keys, a route loop, a DNS leak, a gate that
turns every letter away, a welcome note that routes traffic around the tunnel) and checks pouch against real
referees: the RFC test vectors (RFC 8439, RFC 7693, RFC 5769), the XChaCha20 draft, wireguard-go's KDF test values,
a published Noise IKpsk2 vector, NIST's ACVP vectors for ML-KEM, and two independent implementations of the
protocol, the Linux kernel's WireGuard and wireguard-go, in both directions.

pouch is in `code/pouch`. `code/vendor` holds ML-KEM (`bedrock`) and two small helpers (`veil`), copied in from the
author's earlier books so chapter 15 can use them; `code/vendor/NOTE.md` says from where, at which commit, and what
changed. Each chapter's code is a git tag `chNN` (`ch01` to `ch16`), and each chapter has a folder `code/chNN-*` with
a README listing every lab run as a numbered step, `byhand.py` (every number the chapter works by hand, in plain
Python) and a `run.sh` that rebuilds pouch, repeats the chapter's runs and checks the results. `code/lab` holds the
scripts that make and run the lab VM, and `results/raw/` the outputs the book quotes.

## Getting started

The book's "Before you start" chapter walks through every step below, with what each one printed on the author's
Mac. In short: you need a terminal, git, a C linker and Rust. The linker comes with the build tools: on macOS, the
Xcode Command Line Tools (`xcode-select --install`); on Ubuntu or Debian,
`sudo apt install build-essential git curl python3 pkg-config`. Then install Rust through rustup
(https://rustup.rs), open a new terminal (or run `. "$HOME/.cargo/env"`), and:

```
git clone https://github.com/allthingssecurity/a-vpn-from-scratch-in-rust vpn-book
cd vpn-book
git checkout ch01
cd code
cargo run -q --release -- --version
```

It prints `pouch 0.1.0` (pouch's version follows the chapters: 1.0.0 at `ch16`). `code/rust-toolchain.toml` pins
the Rust version (1.100.1), and rustup installs it the first time cargo runs. Every command in the book runs from
the `code` folder, except the lab scripts, which run from the `vpn-book` folder. At the end of a chapter,
`git checkout ch02` (and so on) moves you to the next chapter's code.

**The lab VM.** From chapter 1 on, the book uses a second computer: a small Linux VM inside your Mac, made with
Lima (`brew install lima`, version 2.2 or newer). One script makes it, with no `sudo` on the Mac, from the
`vpn-book` folder:

```
sh code/lab/setup.sh vm          # creates pouch-lab: Ubuntu 26.04, 2 CPUs, 4 GiB
sh code/lab/linux-box.sh stop    # when you are done for the day; `start` brings it back
```

`setup.sh vm` also installs the build tools, Rust and the first referee inside the VM: Ubuntu's wireguard-tools,
with a check that the Linux kernel's own WireGuard loads (`setup.sh referee` repeats that part alone). Inside the VM
you clone the repository again, and the same code runs on Linux. The other parts of the lab come when a chapter
first needs them:

- `sh code/lab/setup.sh wggo`: inside the VM, wireguard-go built at a pinned commit (chapter 4);
- `sh code/lab/setup.sh acvp`: NIST's two ML-KEM ACVP files (about 3 MB, pinned commit, checked against
  `code/lab/acvp.sha256`) into `code/lab/acvp/` (chapter 15);
- on the Mac, Homebrew's `wireguard-tools` (the official `wg` tool and wireguard-go; chapter 5).

On Ubuntu 26.04 you can also run the lab directly: `sh code/lab/inside-lab-vm-setup.sh base referee` installs the
same tools the VM gets (it uses `sudo` for `apt`). Python 3.9 or newer is optional: it runs each chapter's
`byhand.py`.

**sudo on the Mac.** A program may create a network card on macOS only as root, so the few Mac commands that make
one (a `utun`) need `sudo`; the chapters name each one, and build everything as yourself first. Nothing else needs it.

Tested on a Mac (macOS 27.2.1, Apple M4 Pro, Rust 1.100.1, Lima 2.2.0, wireguard-tools v1.0.20260223,
wireguard-go v0.0.20250522) and in the lab VM (Ubuntu 26.04 LTS, kernel 7.0.0-28-generic, aarch64, Rust 1.100.1).

## The chapters

| Tag | Chapter |
|---|---|
| | **Part I. A pouch with no lock** |
| `ch01` | 1. What the station Wi-Fi sees |
| `ch02` | 2. A network card made of software (TUN) |
| | **Part II. Locks and a handshake** |
| `ch03` | 3. Sealing the pouch (ChaCha20-Poly1305) |
| `ch04` | 4. A fingerprint machine (BLAKE2s, and HMAC over it) |
| `ch05` | 5. The handshake |
| `ch06` | 6. Letters in the pouch |
| | **Part III. A tunnel that survives real life** |
| `ch07` | 7. Keys that change every two minutes |
| `ch08` | 8. Under a flood (cookies) |
| `ch09` | 9. Ira on the move (roaming and routing) |
| `ch10` | 10. Fast enough to forget it is there |
| | **Part IV. A mesh for the family** |
| `ch11` | 11. Ganpat kaka's register (NAT) |
| `ch12` | 12. Hole punching |
| `ch13` | 13. Tanvi's relay |
| `ch14` | 14. The family mesh (a coordination server) |
| | **Part V. Letters that must stay sealed, and the close** |
| `ch15` | 15. A lock for 2040 (post-quantum) |
| `ch16` | 16. What goes wrong, and the close |

## A warning

pouch was written to teach how a VPN works. It is for learning only: it has not been audited or reviewed for
security, and chapter 16 shows the kinds of mistakes around the protocol that break real tunnels. Do not use it to
protect anything real; use an audited implementation. The keys in the chapter folders (`*.conf`, `tanvi.key`) are
test keys made from the book's fixed seed, published here on purpose: never use them for anything real.

"WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld. pouch is an independent
implementation written for the book; it is not affiliated with, sponsored or endorsed by the WireGuard project or its
author.

## License

The code in this repository is under the MIT License (see `LICENSE`). Some of it comes from the author's earlier
books, also under the MIT License, copied in; each copied file's first lines say from where:

- `code/pouch/src/x25519.rs` (X25519, RFC 7748) and `code/vendor/veil` (`ct.rs`, `random.rs`) from the book TLS from
  Scratch in Rust (commit 82b8016);
- `code/vendor/bedrock` (ML-KEM, FIPS 203, with SHA-3, the NTT and the samplers it needs) from the book Post-Quantum
  Cryptography from Scratch in Rust (commit 1d0ccf0), whose Keccak sponge and JSON reader came from the book
  Computing on Secrets: MPC from Scratch in Rust, and its Keccak permutation from the book Zero-Knowledge Proofs from
  Scratch in Rust;
- `code/lab/setup.sh` is adapted from the PQ book's.

The tests carry published test values only, each with its source: the RFCs' vectors (RFC 8439, RFC 7693, RFC 5769,
draft-irtf-cfrg-xchacha-03), the BLAKE2 designers' keyed BLAKE2s answers (CC0), the Noise IKpsk2 vector from
cacophony (BSD-3-Clause), wireguard-go's `device/kdf_test.go` values (MIT), and the case list of the Linux kernel's
replay-window self-test (`drivers/net/wireguard/selftest/counter.c`, GPL-2.0), rewritten as a Rust test with no code
copied. The referees themselves are not part of this repository: the Linux kernel's WireGuard comes with Ubuntu,
wireguard-go (MIT) is built inside the lab VM at a pinned commit by `code/lab/setup.sh wggo`, and NIST's ACVP vectors
(US government work, public domain in the United States) are downloaded by `code/lab/setup.sh acvp` and checked
against `code/lab/acvp.sha256`. The book's text is not part of this repository and is not covered by this license.
