#!/bin/sh
# Chapter 13's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM for namespaces, nftables, tc and tcpdump.
# run.sh calls it through linux-box.sh run; it writes one file per run
# into OUT. About 5 minutes, most of it iperf3.
#   sh code/ch13-relay/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins
./target/release/pouch --version >"$OUT/version.txt"
{ wg --version; uname -r; iperf3 --version | head -n 1; } >"$OUT/referees.txt" 2>&1 || true
NET="$(pwd)/ch13-relay/netns.sh"
R() { sudo env LOGS=/tmp/pouch-ch13 sh "$NET" "$@"; }
cleanup() { R down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want relay; then R relay >"$OUT/relay.txt" 2>&1; fi
if want noudp; then R noudp >"$OUT/noudp.txt" 2>&1; fi
if want manav; then
  R manav >"$OUT/manav.txt" 2>&1
  R manav no-check >"$OUT/manav-no-check.txt" 2>&1
fi
if want upgrade; then R upgrade >"$OUT/upgrade.txt" 2>&1; fi
if want measure; then R measure 3 >"$OUT/measure.txt" 2>&1; fi
if want meltdown; then R meltdown 2 >"$OUT/meltdown.txt" 2>&1; fi
# the referee on the direct path: chapter 12's kernel run, with pouch 0.13
if want kernel; then
  sudo env LOGS=/tmp/pouch-ch12 sh ch12-hole-punching/netns.sh kernel-pouch-starts >"$OUT/kernel.txt" 2>&1
fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
