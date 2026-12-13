#!/bin/sh
# Chapter 12's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM for namespaces, nftables and the kernel's
# WireGuard. run.sh calls it through linux-box.sh run; it writes one file
# per run into OUT. About 12 minutes, most of it the three `door` runs
# waiting out a register line's life.
#   sh code/ch12-hole-punching/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins
./target/release/pouch --version >"$OUT/version.txt"
{ wg --version; uname -r; } >"$OUT/referees.txt" 2>&1 || true
NET="$(pwd)/ch12-hole-punching/netns.sh"
R() { sudo env LOGS=/tmp/pouch-ch12 sh "$NET" "$@"; }
cleanup() { R down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want punch; then R punch >"$OUT/punch.txt" 2>&1; fi
if want tunnel; then R tunnel >"$OUT/tunnel.txt" 2>&1; fi
if want strict; then R punch provider >"$OUT/punch-strict.txt" 2>&1; fi
if want matrix; then R matrix 3 >"$OUT/matrix.txt" 2>&1; fi
if want ipv6; then R ipv6 >"$OUT/ipv6.txt" 2>&1; fi
if want kernel; then
  R kernel >"$OUT/kernel.txt" 2>&1
  R kernel-pouch-starts >"$OUT/kernel-pouch-starts.txt" 2>&1
fi
if want one-punch; then
  R one-punch 1 >"$OUT/one-punch.txt" 2>&1
  R one-punch 35 >"$OUT/one-punch-late.txt" 2>&1
fi
if want door; then
  R door ira.conf 140 >"$OUT/door-none.txt" 2>&1
  R door ira-keepalive.conf 140 >"$OUT/door-keepalive.txt" 2>&1
  R door ira-every-second.conf 60 >"$OUT/door-every-second.txt" 2>&1
fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
