#!/bin/sh
# Runs INSIDE the lab VM pouch-lab (linux-box.sh setup|referee|wggo, or
# setup.sh vm|referee|wggo on the Mac). It installs what a reader on Ubuntu
# 26.04 installs, and nothing else. Safe to repeat. Parts:
#
#   base      build tools, git, curl, python3, xxd, iproute2, tcpdump,
#             nftables, conntrack, iperf3, and Rust through rustup at $RUST
#   referee   the kernel's own WireGuard: wireguard-tools from apt, a check
#             that `ip link add ... type wireguard` works, and the AppArmor
#             override Ubuntu 26.04 needs (research/lab-probe.md §2.3)
#   wggo      wireguard-go, the second referee, built from the pinned commit
#             of the GitHub mirror with Go from apt (golang-go), into
#             ~/referees/wireguard-go (lab-probe §5: 6 s on 2 CPUs)
#   versions  print the versions the chapters' "Tested on" lists quote
#
#   sh inside-lab-vm-setup.sh [--dry-run] [base] [referee] [wggo] [versions]
#   (no part: base referee versions)
#
# Every `sudo` here is inside the VM, never on the Mac. Values come from the
# environment (linux-box.sh passes RUST, WG_GO_REPO, WG_GO_COMMIT and
# WG_APPARMOR_DAC from env.sh).
#
# Adapted from the PQ book's code/lab/inside-linux-box-setup.sh (commit
# 1d0ccf0), with the lab probe's findings (research/lab-probe.md §2, §5, §9).
set -e
RUST=${RUST:-1.100.1}
WG_GO_REPO=${WG_GO_REPO:-https://github.com/WireGuard/wireguard-go}
WG_GO_COMMIT=${WG_GO_COMMIT:-b3bc704ef0ee21a36298601a9e1e5ff90377ac52}
WG_APPARMOR_DAC=${WG_APPARMOR_DAC:-0}
DRY=
[ "${1:-}" = "--dry-run" ] && { DRY=1; shift; }
run() { if [ -n "$DRY" ]; then echo "would run: $*"; else "$@"; fi; }
say() { echo "lab-vm: $*"; }

part_base() {
  run sudo apt-get update -q
  run sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
    ca-certificates curl build-essential pkg-config git python3 xxd \
    iproute2 iputils-ping tcpdump nftables conntrack iperf3
  if [ ! -x "$HOME/.cargo/bin/rustup" ]; then
    if [ -n "$DRY" ]; then
      echo "would run: curl https://sh.rustup.rs | sh -s -- -y -q --profile minimal --default-toolchain $RUST"
    else
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
        sh -s -- -y -q --profile minimal --default-toolchain "$RUST"
    fi
  fi
  [ -n "$DRY" ] || . "$HOME/.cargo/env"
  run rustup toolchain install "$RUST" --profile minimal -c rustfmt -c clippy
}

# Ubuntu 26.04 confines /usr/bin/wg with an AppArmor profile that lets it
# read and write only under /etc/wireguard/ (lab-probe §2.3). Keys stay there
# or come through stdin; the one thing the book needs beyond that is for
# `wg` to talk to a userspace peer's control socket in /run/wireguard/
# (wireguard-go's, and later pouch's own). The local override adds exactly
# that line. boringtun (a sidebar, not a referee) also needs dac_override,
# because it chowns /run/wireguard to the login user: WG_APPARMOR_DAC=1 adds
# that second line.
APPARMOR_LOCAL=/etc/apparmor.d/local/wg
part_referee() {
  run sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends wireguard-tools
  # The module ships with the kernel (Linux 5.6 and later): a throwaway
  # device in a throwaway namespace proves it loads.
  run sudo ip netns add pouch-check
  run sudo ip -n pouch-check link add wg-check type wireguard
  run sudo ip netns del pouch-check
  if [ -f /etc/apparmor.d/wg ] || [ -n "$DRY" ]; then
    lines='  /run/wireguard/*.sock rw,   # pouch book: let wg talk to userspace peers (wireguard-go, pouch)'
    if [ "$WG_APPARMOR_DAC" = 1 ]; then
      lines="$lines
  capability dac_override,    # pouch book: boringtun chowns /run/wireguard to the login user"
    fi
    if [ -n "$DRY" ]; then
      echo "would write $APPARMOR_LOCAL:"
      echo "$lines"
      echo "would run: sudo apparmor_parser -r /etc/apparmor.d/wg"
    else
      printf '%s\n' "$lines" | sudo tee "$APPARMOR_LOCAL" >/dev/null
      sudo apparmor_parser -r /etc/apparmor.d/wg
      say "AppArmor: $APPARMOR_LOCAL written, profile wg reloaded"
    fi
  else
    say "no /etc/apparmor.d/wg here: no override needed"
  fi
}

part_wggo() {
  run sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends golang-go make
  dir=$HOME/referees/wireguard-go
  if [ -x "$dir/wireguard-go" ] && [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" = "$WG_GO_COMMIT" ]; then
    say "wireguard-go at $WG_GO_COMMIT is already built"
    return
  fi
  run mkdir -p "$HOME/referees"
  run rm -rf "$dir"
  run git clone -q "$WG_GO_REPO" "$dir"
  run git -C "$dir" checkout -q "$WG_GO_COMMIT"
  if [ -n "$DRY" ]; then
    echo "would run: (cd $dir && GOFLAGS=-p=2 nice -n 19 make)"
  else
    (cd "$dir" && GOFLAGS=-p=2 nice -n 19 make >/dev/null)
    say "wireguard-go: $("$dir/wireguard-go" --version | head -n 1)"
  fi
}

part_versions() {
  [ -n "$DRY" ] && { echo "would print: os, kernel, rust, python, wg, wireguard-go versions"; return; }
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  . /etc/os-release && echo "os: $PRETTY_NAME ($(uname -m)), kernel $(uname -r)"
  echo "rust: $(rustc +"$RUST" --version 2>/dev/null || echo 'not installed')"
  echo "python: $(python3 --version)"
  echo "wg: $(wg --version 2>/dev/null || echo 'not installed (part referee)')"
  if [ -x "$HOME/referees/wireguard-go/wireguard-go" ]; then
    echo "wireguard-go: $("$HOME/referees/wireguard-go/wireguard-go" --version | head -n 1)"
  else
    echo "wireguard-go: not built (part wggo)"
  fi
}

PARTS=${*:-base referee versions}
for p in $PARTS; do
  case $p in
    base | referee | wggo | versions) "part_$p" ;;
    *) echo "lab-vm: unknown part '$p' (base referee wggo versions)" >&2; exit 1 ;;
  esac
done
