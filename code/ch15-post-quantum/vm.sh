#!/bin/sh
# Chapter 15's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM for namespaces, tcpdump and the kernel's
# WireGuard. run.sh calls it through linux-box.sh run; it writes one file
# per run into OUT. About 6 minutes: the four recordings (35 s each), then
# the two kernel runs (250 s each) side by side.
#   sh code/ch15-post-quantum/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins
./target/release/pouch --version >"$OUT/version.txt"
{ wg --version; uname -r; } >"$OUT/referees.txt" 2>&1 || true
NET="$(pwd)/ch15-post-quantum/netns.sh"
R() { sudo env LOGS=/tmp/pouch-ch15 "$@"; }
cleanup() {
  for p in c15- c15a- c15b-; do R P=$p sh "$NET" down 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
for m in plain pq quick-typed quick-hash; do
  if want "$m"; then R P=c15- sh "$NET" record "$m" >"$OUT/record-$m.txt" 2>&1; fi
done
if want kernel; then
  R P=c15a- sh "$NET" kernel-ira >"$OUT/kernel-ira.txt" 2>&1 &
  A=$!
  R P=c15b- sh "$NET" kernel-raghav >"$OUT/kernel-raghav.txt" 2>&1 &
  B=$!
  wait $A; wait $B
fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
