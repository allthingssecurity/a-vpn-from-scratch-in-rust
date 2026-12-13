#!/bin/sh
# Chapter 7's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator
# (namespaces, TUN devices, the referees, tcpdump, the kernel log). run.sh
# calls it through linux-box.sh run; it writes one file per run into OUT.
# Chapter 6's pouch, for the wall, is built from lab/out/ch07/ch06 (run.sh
# puts `git archive ch06` there). About 22 minutes: five runs are 200 s.
#   sh code/ch07-timers/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins --examples
POUCH06=
if [ -d lab/out/ch07/ch06/code ]; then
  (cd lab/out/ch07/ch06/code && CARGO_TARGET_DIR=/tmp/pouch-ch06-target nice -n 19 cargo build -q --release -j 2 -p pouch)
  POUCH06=/tmp/pouch-ch06-target/release/pouch
fi
NET="$(pwd)/ch07-timers/netns.sh"
LOGS=/tmp/pouch-ch07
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
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
# 1. The wall: chapter 6's pouch for 200 s.
if want wall && [ -n "$POUCH06" ]; then
  mark; sudo env LOGS=$LOGS POUCH=$POUCH06 sh "$NET" wall >"$OUT/wall.txt" 2>&1; klog wall-klog.txt
fi
# 2. Over 3 minutes each, both referees, both directions.
if want long; then
  mark; N long-kernel >"$OUT/long-kernel.txt" 2>&1; klog long-kernel-klog.txt
  sudo cp $LOGS/ekta-long.pcap $LOGS/laptop-keys.txt "$OUT/"
  N long-kernel-reverse >"$OUT/long-kernel-reverse.txt" 2>&1
  N long-wggo >"$OUT/long-wggo.txt" 2>&1
  N long-wggo-reverse >"$OUT/long-wggo-reverse.txt" 2>&1
  ./target/release/examples/ch07_thief "$OUT/laptop-keys.txt" "$OUT/ekta-long.pcap" >"$OUT/thief-long.txt" 2>&1
fi
# 3. Retries, giving up, keepalives, the clock.
if want short; then
  N drop >"$OUT/drop.txt" 2>&1
  mark; N drop-kernel >"$OUT/drop-kernel.txt" 2>&1; klog drop-kernel-klog.txt
  N giveup >"$OUT/giveup.txt" 2>&1
  N quiet >"$OUT/quiet.txt" 2>&1
  mark; N clock >"$OUT/clock.txt" 2>&1; klog clock-klog.txt
  N thief >"$OUT/thief.txt" 2>&1
  N thief --quick-fix-keep-keys >"$OUT/thief-keep.txt" 2>&1
fi
sudo chown -R "$(id -u)" "$OUT"
N down
echo "vm.sh: done"
