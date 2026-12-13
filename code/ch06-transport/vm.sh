#!/bin/sh
# Chapter 6's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator
# (namespaces, TUN devices, the referees, tcpdump, the kernel log). run.sh
# calls it through linux-box.sh run; it writes one file per run into OUT.
#   sh code/ch06-transport/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch
NET="$(pwd)/ch06-transport/netns.sh"
LOGS=/tmp/pouch-ch06
N() { sudo env LOGS=$LOGS WGGO="$HOME/referees/wireguard-go/wireguard-go" sh "$NET" "$@"; }
cleanup() { N down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
cleanup
# The mark is the time of the log's last line, not a line count: the log is a
# ring that drops its oldest lines when full, after a few chapters' runs.
mark() { MARK=$(sudo dmesg | tail -n 1 | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p'); }
klog() {
  sudo dmesg | awk -v m="${MARK:-0}" '{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t); if (t + 0 > m + 0) print }' | grep 'wireguard: wg0' |
    sed 's/^\[ *[0-9.]*\] //' >"$OUT/$1" || true
}
# 1. pouch and the kernel, both directions; then wireguard-go, both ways.
FOR=12 N kernel >"$OUT/kernel.txt" 2>&1
FOR=12 N kernel-reverse >"$OUT/kernel-reverse.txt" 2>&1
FOR=12 N wggo >"$OUT/wggo.txt" 2>&1
FOR=12 N wggo-reverse >"$OUT/wggo-reverse.txt" 2>&1
# 2. Manav on the path: the window, then Raghav's quick fix.
mark
FOR=10 N manav >"$OUT/manav.txt" 2>&1
klog manav-klog.txt
FOR=10 N manav --quick-fix-greater-only >"$OUT/greater.txt" 2>&1
# 3. Timings: one ping on four cables, 50 pings, file copies.
N measure >"$OUT/measure.txt" 2>&1
for f in $LOGS/hop-*.txt $LOGS/measure-transfer.txt; do cp "$f" "$OUT/"; done
N down
echo "vm.sh: done"
