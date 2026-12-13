#!/bin/sh
# Chapter 16's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM for namespaces, DHCP, nftables, tcpdump and the
# kernel's WireGuard. run.sh calls it through linux-box.sh run; it writes
# one file per run into OUT. About 2 minutes, plus the build.
#   sh code/ch16-what-goes-wrong/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins --examples
./target/release/pouch --version >"$OUT/version.txt"
{ wg --version; dhcpcd --version | head -1; busybox | head -1; nft --version; } >"$OUT/referees.txt" 2>&1 || true
NET="$(pwd)/ch16-what-goes-wrong/netns.sh"
N() { sudo env LOGS=/tmp/pouch-ch16 sh "$NET" "$@"; }
cleanup() { N down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
cleanup
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want leak; then
  N leak ekta >"$OUT/leak-ekta.txt" 2>&1
  N leak rogue >"$OUT/leak-rogue.txt" 2>&1
  N leak-wg-quick >"$OUT/leak-wg-quick.txt" 2>&1
fi
if want killswitch; then N killswitch >"$OUT/killswitch.txt" 2>&1; fi
if want netns; then N netns >"$OUT/netns.txt" 2>&1; fi
if want fuzz; then
  nice -n 19 ./target/release/examples/ch16_fuzz 1000000 >"$OUT/fuzz.txt" 2>&1
fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
