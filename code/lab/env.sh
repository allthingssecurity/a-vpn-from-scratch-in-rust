# Settings shared by the lab scripts and the chapters' run.sh files. Every
# value can be overridden from the environment, so you never need to edit this
# file:
#   BOX_MEMORY=6 sh code/lab/linux-box.sh create
# Nothing here is secret. Chapter 1 needs none of this (WRITERS.md): a reader
# there has only Rust, a terminal and the lab VM that "Before you start" made.
#
# Scripts source this file; a reader never does. Every command the book shows
# the reader names its tool by its full path in the checkout (WRITERS.md,
# "Commands in the text").
#
# Adapted from the PQ book's code/lab/env.sh (bedrock, commit 1d0ccf0).

# The book's root, whichever folder a script is called from (code/lab/,
# code/tools/ or code/chNN-slug/: all two levels below the root).
# bash sets BASH_SOURCE when sourced; zsh and dash set $0 to the script that
# sources this file, which lives two levels below the root too.
_env_here=${BASH_SOURCE:-$0}
BOOK=${BOOK:-$(cd "$(dirname "$_env_here")/../.." && pwd)}
CODE=${CODE:-$BOOK/code}
RESULTS=${RESULTS:-$BOOK/results}
CACHE=${CACHE:-$BOOK/code/lab/cache}     # downloads (not in git)
OUT=${OUT:-$BOOK/code/lab/out}           # scratch files made by run.sh (not in git)
# A writer's git worktree has no downloads of its own (cache/): _lab NAME then
# names the main checkout's lab folder. In a normal checkout, and in a ZIP
# download with no .git at all (git fails, `|| true` keeps going), it always
# answers $BOOK/code/lab.
_lab() {
  if [ ! -e "$BOOK/code/lab/$1" ]; then
    _git_common=$(git -C "$BOOK" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)
    _main_lab=${_git_common%/.git}/code/lab
    if [ -n "$_git_common" ] && [ -e "$_main_lab/$1" ]; then echo "$_main_lab"; return; fi
  fi
  echo "$BOOK/code/lab"
}

# --- Pinned versions (research/lab-probe.md §1 and §2, run 2026-12-13) ---
RUST=${RUST:-1.100.1}                    # same as code/rust-toolchain.toml (stable; the PQ book's)
LIMA_VERSION=${LIMA_VERSION:-2.2.0}      # limactl --version on the Mac
PYTHON_MIN=${PYTHON_MIN:-3.9}            # python3 for byhand.py (standard library only; Apple ships 3.9)
# Homebrew's wireguard-tools on the Mac (pulls wireguard-go and bash, about
# 16 MB): the official `wg` and the second referee. lab-probe §1.2.
WG_TOOLS_VERSION=${WG_TOOLS_VERSION:-1.0.20260223}
WG_GO_VERSION=${WG_GO_VERSION:-0.0.20250522}

# --- The referees (research/facts.md §2 and §3) ---
# 1. Linux kernel WireGuard in the lab VM: the main referee. Ubuntu 26.04's
#    kernel 7.0 has the module; `ip link add wg0 type wireguard` (lab-probe
#    §2.2). Configured with Ubuntu's wireguard-tools from apt.
# 2. wireguard-go: the second referee, the WireGuard project's own userspace
#    peer (MIT). Built in the VM from this commit of the GitHub mirror (the
#    canonical git.zx2c4.com clone stalled for 5 minutes in the probe).
#    Go comes from apt (golang-go 1.26). On the Mac it comes from Homebrew.
WG_GO_REPO=${WG_GO_REPO:-https://github.com/WireGuard/wireguard-go}
WG_GO_COMMIT=${WG_GO_COMMIT:-b3bc704ef0ee21a36298601a9e1e5ff90377ac52}   # 0.0.20250522-3-gb3bc704, 2026-10-25
# 3. Published test values, copied into the tests by the chapter that needs
#    them (no download): RFC 8439 (ChaCha20-Poly1305), RFC 7693 (BLAKE2s),
#    draft-irtf-cfrg-xchacha-03 (XChaCha20-Poly1305), RFC 7748 (X25519),
#    RFC 5769 (STUN), wireguard-go's device/kdf_test.go at WG_GO_COMMIT
#    (HMAC-BLAKE2s KDF), the cacophony Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s
#    vector at CACOPHONY_COMMIT, NIST's ML-KEM values (vendor/bedrock's tests).
CACOPHONY_REPO=${CACOPHONY_REPO:-https://github.com/haskell-cryptography/cacophony}
CACOPHONY_COMMIT=${CACOPHONY_COMMIT:-8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247}
#    NIST's ML-KEM values for chapter 15 are the one download: two ACVP files
#    (below), checked against code/lab/acvp.sha256.
ACVP_REPO=${ACVP_REPO:-https://github.com/usnistgov/ACVP-Server}
ACVP_COMMIT=${ACVP_COMMIT:-c719d09ba78c58c8a2083f0967c23fafb2e088bc}       # 2026-12-01, the PQ book's pin
ACVP_RAW=${ACVP_RAW:-https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP_COMMIT/gen-val/json-files}
ACVP_DIR=${ACVP_DIR:-$(_lab acvp)/acvp}  # code/lab/acvp/<folder>/internalProjection.json (not in git)
ACVP_MANIFEST_SHA256=${ACVP_MANIFEST_SHA256:-0d9851a66d8f8782fb942815dc492b410df511b8b07cd9529156c14b9062345e}
export ACVP_DIR                          # vendor/bedrock's tests read it
# boringtun is NOT a referee (it does not pad; its cookie covers the IP only):
# a sidebar at most (OUTLINE.md, Decisions).

# --- The network ---
# On the Mac, every party the book starts is a separate process on 127.0.0.1,
# one port each from this block. It avoids the TLS book's 7400/7401, the MPC
# book's 7500-7509 and the PQ book's 7600-7609.
PARTY_HOST=${PARTY_HOST:-127.0.0.1}      # never 0.0.0.0 on the Mac
PORT_FIRST=${PORT_FIRST:-7700}
PORT_LAST=${PORT_LAST:-7709}
PORT_I=${PORT_I:-7700}                   # Ira's pouch (the initiator)
PORT_R=${PORT_R:-7701}                   # Raghav's pouch (the responder)
PORT_M=${PORT_M:-7702}                   # Manav's tamperer (copies, drops, reorders, replays)
PORT_STUN=${PORT_STUN:-7703}             # our address-discovery server, on the Mac
PORT_RELAY=${PORT_RELAY:-7704}           # Tanvi's relay (TCP), on the Mac
PORT_COORD=${PORT_COORD:-7705}           # the family's coordination server, on the Mac
# Inside the lab VM every peer lives in its own network namespace (lab-probe
# §2.4, §4), so the real ports can be used there without touching the VM's
# own: WireGuard's 51820, STUN's 3478. Test addresses only (RFC 5737
# TEST-NET-1 and -2 on the "wires", 10.9.0.0/24 inside the tunnel).
WG_PORT=${WG_PORT:-51820}
STUN_PORT=${STUN_PORT:-3478}
NETNS_WIRE=${NETNS_WIRE:-192.0.2.0/24}   # alice/bob style veth wire (TEST-NET-1)
NETNS_WAN=${NETNS_WAN:-198.51.100.0/24}  # the simulated internet behind the NAT routers (TEST-NET-2)
TUNNEL_NET=${TUNNEL_NET:-10.9.0.0/24}    # addresses inside the tunnel

# --- Fixed values: every run.sh uses these, so every byte in the book repeats
# on any machine (WRITERS.md, pouch: the design). Test values only. ---
FIXED_SEED=${FIXED_SEED:-20261213}       # seeds pouch's test random source (keys, ephemerals, indices)
FIXED_NOW=${FIXED_NOW:-1797120000}       # "now" for TAI64N and timers: 2026-12-13 00:00:00 UTC

# --- The book's public repository (build.py's REPO; chapter headers link it) ---
REPO=${REPO:-https://github.com/allthingssecurity/a-vpn-from-scratch-in-rust}

# --- The lab VM: pouch-lab, one Lima VM (Ubuntu 26.04 arm64) with the kernel's
# own WireGuard as the referee (research/lab-probe.md §2, §9). Made by the
# chapter 1/2 writers with `sh code/lab/setup.sh vm`, kept for the whole book,
# stopped when idle. Never touch the unrelated Lima instance `vmm`. ---
LIMACTL=${LIMACTL:-$(command -v limactl || echo limactl)}
BOX=${BOX:-pouch-lab}
BOX_CPUS=${BOX_CPUS:-2}
BOX_MEMORY=${BOX_MEMORY:-4}              # GiB (the probe peaked well under 3)
BOX_DISK=${BOX_DISK:-12}                 # GiB: Rust, the build, wireguard-go (the probe peaked at 4.0 GB)
BOX_TEMPLATE=${BOX_TEMPLATE:-template:ubuntu-26.04}
# A second network card the Mac can reach (Lima's vzNAT: no root needed on
# macOS 13 or newer), so chapter 1's UDP packet can go from the Mac to the VM.
# Lima's own port forwarding stays off for every guest port, TCP and UDP
# (lab-probe §2.1: the TCP-only ignore rule still forwarded UDP 5353).
# Set BOX_NETWORK= (empty) to leave it out.
BOX_NETWORK=${BOX_NETWORK-vzNAT}
# Never these: the probe's Lima instance and any VM the lab did not create.
BOX_NEVER=${BOX_NEVER:-vmm}
