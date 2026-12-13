#!/bin/sh
# Chapter 5's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator
# (namespaces, the kernel's wg0, tcpdump, the kernel log). run.sh calls it
# through linux-box.sh run; it writes one file per run into OUT.
#   sh code/ch05-handshake/vm.sh OUT
# pouch's side is seeded and its clock fixed (netns.sh), so letter 1 is the
# same bytes on every run; the kernel's side is real, so letter 2 differs
# on every run.
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch
NET="$(pwd)/ch05-handshake/netns.sh"
N() { sudo env LOGS=/tmp/pouch-ch05 sh "$NET" "$@"; }

cleanup() {
  sudo pkill -f 'release/pouch (handshake|send)' 2>/dev/null || true
  sudo pkill tcpdump 2>/dev/null || true
  N down 2>/dev/null || true
}
trap cleanup EXIT INT TERM
cleanup
E() { n=$1; shift; sudo ip netns exec "$n" "$@"; }
# The kernel's own notes (dynamic debug) since a mark, without the uptime.
# The mark is the time of the log's last line, not a line count: the log is a
# ring that drops its oldest lines when full, after a few chapters' runs.
mark() { MARK=$(sudo dmesg | tail -n 1 | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p'); }
klog() {
  sudo dmesg | awk -v m="${MARK:-0}" '{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t); if (t + 0 > m + 0) print }' | grep 'wireguard: wg0' |
    sed 's/^\[ *[0-9.]*\] //' >"$OUT/$1" || true
}
# capture NETNS FILE COUNT [FLAGS]: tcpdump on that machine's cable for at
# most 4 seconds, started a moment before the run.
capture() {
  E "$1" timeout 4 tcpdump -n -tt $4 -c "$3" -i eth0 udp port 51820 >"$OUT/$2" 2>&1 &
}

# 1. First light: pouch (Ira) writes, the kernel (Raghav's box) answers.
mark
N up >"$OUT/first-up.txt"
capture ira first-ekta.txt 2 -X
capture ira hops-ira.txt 2
capture raghav hops-raghav.txt 2
sleep 1
N write >"$OUT/first-pouch.txt" 2>&1
wait
E raghav wg show wg0 >"$OUT/first-wgshow.txt"
klog first-klog.txt

# 2. Manav posts a copy of letter 1 from his machine, a second later.
sleep 1
mark
E raghav wg show wg0 transfer >"$OUT/manav-before.txt"
capture raghav manav-raghav.txt 5
sleep 1
N manav >"$OUT/manav-send.txt" 2>&1
wait || true
E raghav wg show wg0 transfer >"$OUT/manav-after.txt"
klog manav-klog.txt

# 3. Raghav's quick fix: no mac1. The kernel says nothing back.
mark
N up >/dev/null
capture raghav nomac1-raghav.txt 5
sleep 1
N write --quick-fix-no-mac1 >"$OUT/nomac1-pouch.txt" 2>&1 || true
wait || true
E raghav wg show wg0 >"$OUT/nomac1-wgshow.txt"
klog nomac1-klog.txt

# 4. The other way round: the kernel (Ira's side) writes, pouch answers.
mark
N up-reverse >"$OUT/reverse-up.txt"
capture raghav reverse-ekta.txt 3
sleep 1
N reverse keep >"$OUT/reverse.txt" 2>&1
wait || true
E ira wg show wg0 >"$OUT/reverse-wgshow.txt"
klog reverse-klog.txt

# 5. Twenty-one handshakes, 100 ms apart, timed by pouch.
N up >/dev/null
N write --count 21 >"$OUT/timing.txt" 2>&1
N down
echo "vm.sh: done"
