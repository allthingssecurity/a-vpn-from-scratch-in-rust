#!/bin/sh
# Chapter 8's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator
# (namespaces, TUN devices, the kernel's WireGuard, tcpdump, the kernel
# log). run.sh calls it through linux-box.sh run; it writes one file per
# run into OUT. Chapter 7's pouch, for the wall, is built from
# lab/out/ch08/ch07 (run.sh puts `git archive ch07` there). About 7
# minutes: each flood is 100,000 letters 1 a second for 20 s.
#   sh code/ch08-cookies/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins --examples
POUCH07=
if [ -d lab/out/ch08/ch07/code ]; then
  (cd lab/out/ch08/ch07/code && CARGO_TARGET_DIR=/tmp/pouch-ch07-target nice -n 19 cargo build -q --release -j 2 -p pouch)
  POUCH07=/tmp/pouch-ch07-target/release/pouch
fi
NET="$(pwd)/ch08-cookies/netns.sh"
LOGS=/tmp/pouch-ch08
N() { sudo env LOGS=$LOGS RATE=100000 SECS=20 sh "$NET" "$@"; }
cleanup() { N down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
cleanup
# The mark is the time of the log's last line, not a line count: the log is a
# ring that drops its oldest lines when full, after a few chapters' runs.
mark() { sleep 6; MARK=$(sudo dmesg | tail -n 1 | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p'); }
klog() { # the kernel's lines for our peer, without the flood's made-up addresses
  sudo dmesg | awk -v m="${MARK:-0}" '{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t); if (t + 0 > m + 0) print }' | grep 'wireguard: wg0' | grep -v '203\.0\.113\.' |
    sed 's/^\[ *[0-9.]*\] //' >"$OUT/$1" || true
}
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want wall && [ -n "$POUCH07" ]; then
  sudo env LOGS=$LOGS RATE=100000 SECS=20 POUCH=$POUCH07 sh "$NET" wall >"$OUT/wall.txt" 2>&1
fi
if want flood; then
  N flood >"$OUT/flood.txt" 2>&1
  N flood --no-cookies >"$OUT/flood-no-cookies.txt" 2>&1
  N flood --quick-fix-rate-limit >"$OUT/flood-rate-limit.txt" 2>&1
  sudo env LOGS=$LOGS RATE=100000 SECS=20 FROM=192.0.2.1 sh "$NET" flood --quick-fix-rate-limit >"$OUT/flood-rate-limit-as-ira.txt" 2>&1
  sudo env LOGS=$LOGS RATE=100000 SECS=20 FROM=192.0.2.1 sh "$NET" flood >"$OUT/flood-as-ira.txt" 2>&1
fi
if want kernel; then
  mark; N kernel >"$OUT/kernel.txt" 2>&1; klog kernel-klog.txt
  mark; N kernel-reverse >"$OUT/kernel-reverse.txt" 2>&1; klog kernel-reverse-klog.txt
fi
if want steal; then
  N steal >"$OUT/steal.txt" 2>&1
  N steal --quick-fix-cookie-ip-only >"$OUT/steal-ip-only.txt" 2>&1
fi
if want move; then
  N move >"$OUT/move.txt" 2>&1
  N move-kernel >"$OUT/move-kernel.txt" 2>&1
fi
sudo chown -R "$(id -u)" "$OUT"
N down
echo "vm.sh: done"
