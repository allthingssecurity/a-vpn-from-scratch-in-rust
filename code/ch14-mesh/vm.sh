#!/bin/sh
# Chapter 14's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM for namespaces, nftables and the kernel's
# WireGuard. run.sh calls it through linux-box.sh run; it writes one file
# per run into OUT. About 3 minutes.
#   sh code/ch14-mesh/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins
./target/release/pouch --version >"$OUT/version.txt"
{ wg --version; uname -r; } >"$OUT/referees.txt" 2>&1 || true
NET="$(pwd)/ch14-mesh/netns.sh"
R() { sudo env LOGS=/tmp/pouch-ch14 sh "$NET" "$@"; }
cleanup() { R down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want mesh; then R mesh >"$OUT/mesh.txt" 2>&1; fi
if want manav; then
  R manav >"$OUT/manav.txt" 2>&1
  R manav no-approval >"$OUT/manav-no-approval.txt" 2>&1
fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
