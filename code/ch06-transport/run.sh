#!/bin/sh
# Chapter 6, "Letters in the pouch": reruns every output the chapter quotes,
# into results/raw/ch06-*.txt.
#   sh code/ch06-transport/run.sh
# The Mac part: byhand.py (the letter sealed again in Python, padding, the
# windows), the unit tests of transport.rs and replay.rs (the kernel's own
# window self-test among them), the letters in one process checked against
# Python, and the costs. The lab VM part (vm.sh, through linux-box.sh run):
# the whole tunnel against the kernel's WireGuard and wireguard-go, both
# directions; Manav on the path; Raghav's quick fix; the timings.
# No sudo on the Mac.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch06
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch06-run
mkdir -p "$RAW" "$SCRATCH"
cd "$CODE"
L() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }
cleanup() {
  L sh -c 'sudo pkill -f "release/pouch"; sudo pkill tcpdump; sudo pkill -f "wireguard-go -f"' >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

nice -n 19 cargo build -q --release -j 2 -p pouch --bins --examples
BIN="${CARGO_TARGET_DIR:-$CODE/target}/release"
VMINFO=
header() {
  echo "# $1"
  if [ "$2" = vm ]; then
    echo "# the lab VM: $VMINFO, $(date -u +%Y-%m-%d)"
  else
    echo "# the Mac: macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string), $(rustc --version), $(date -u +%Y-%m-%d)"
  fi
}

# --- by hand, then by python3; the tests ---
{ header "python3 code/ch06-transport/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --lib -- transport replay"
  nice -n 19 cargo test -j 2 -p pouch --lib -- transport replay 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"

# --- the Mac: letters in one process, checked against Python ---
{ header "cargo run -q --release --example ch06_transport"; "$BIN/examples/ch06_transport"; } >"$RAW/$CH-transport.txt"
{ header "every value of 32 or more hex digits in ch06-transport.txt, looked up in ch06-byhand.txt (Python)"
  n=0 bad=0
  for v in $(grep -v '^#' "$RAW/$CH-transport.txt" | grep -o -E '[0-9a-f]{32,}'); do
    n=$((n + 1))
    grep -q "$v" "$RAW/$CH-byhand.txt" || { bad=$((bad + 1)); echo "not in Python's output: $v"; }
  done
  echo "$n values from pouch, $bad not matched by Python"
  # and every line of the windows, word for word
  a=$(grep -E '^§6\.4 counter|^§6\.5 counter|^§6\.9 Manav' "$RAW/$CH-transport.txt" | sed 's/^§6\.[0-9]* //')
  b=$(grep -E '^§6\.4 counter|^§6\.5 counter|^§6\.9 Manav' "$RAW/$CH-byhand.txt" | sed 's/^§6\.[0-9]* //')
  [ "$a" = "$b" ] && echo "the window lines: the same in Rust and Python" || echo "the window lines differ"
} >"$RAW/$CH-python.txt"
{ header "cargo run -q --release --example ch06_speed (release build, nice -n 19)"
  nice -n 19 "$BIN/examples/ch06_speed"; } >"$RAW/$CH-speed.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(wg --version | cut -d" " -f1-2), wireguard-go $($HOME/referees/wireguard-go/wireguard-go --version | head -1 | cut -d" " -f2)"')
sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch06-transport/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
  { cat "$SCRATCH/vm.log" >&2; exit 1; }
grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
rm -rf "$SCRATCH/vm"
"$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILES...
  name=$1 cmd=$2; shift 2
  { header "$cmd" vm; for f in "$@"; do
      [ $# -gt 1 ] && echo "## $f"
      cat "$V/$f"; done; } >"$RAW/$CH-$name.txt"
}
keep kernel "pouch-lab\$ sudo sh ch06-transport/netns.sh kernel" kernel.txt
keep kernel-reverse "pouch-lab\$ sudo sh ch06-transport/netns.sh kernel-reverse" kernel-reverse.txt
keep wggo "pouch-lab\$ sudo sh ch06-transport/netns.sh wggo" wggo.txt
keep wggo-reverse "pouch-lab\$ sudo sh ch06-transport/netns.sh wggo-reverse" wggo-reverse.txt
keep manav "pouch-lab\$ sudo sh ch06-transport/netns.sh manav; the kernel's log (dmesg, dynamic debug on)" manav.txt manav-klog.txt
keep greater "pouch-lab\$ sudo sh ch06-transport/netns.sh manav --quick-fix-greater-only" greater.txt
keep ekta "pouch-lab\$ sudo ip netns exec ira tcpdump -tt -n -c 2 -i eth0 -X udp port 51820 (netns.sh measure, one ping)" hop-ira-eth0.txt
keep hops "pouch-lab\$ tcpdump -tt -n -c 2 on ira's pouch0 and eth0, raghav's eth0 and wg0 (netns.sh measure, one ping)" \
  hop-ira-pouch0.txt hop-ira-eth0.txt hop-raghav-eth0.txt hop-raghav-wg0.txt
keep measure "pouch-lab\$ sudo sh ch06-transport/netns.sh measure (50 pings, 0.05 s apart; 3 copies of 64 MiB with curl; then the kernel on both sides; then no tunnel)" \
  measure.txt measure-transfer.txt

# --- the checks: the numbers the chapter quotes are still there ---
grep -q 'test result: ok. 9 passed' "$RAW/$CH-test.txt"
grep -q 'kernel_selftest_cases ... ok' "$RAW/$CH-test.txt"
grep -q ' 0 not matched by Python' "$RAW/$CH-python.txt"
grep -q 'the window lines: the same in Rust and Python' "$RAW/$CH-python.txt"
grep -q '§6.1 letter, 128 bytes, type 4' "$RAW/$CH-transport.txt"
grep -q 'refuse a copied letter 1' "$RAW/$CH-speed.txt"
for f in kernel kernel-reverse wggo wggo-reverse; do
  grep -q '3 packets transmitted, 3 received' "$RAW/$CH-$f.txt"
  [ "$(grep -c '3 packets transmitted, 3 received' "$RAW/$CH-$f.txt")" = 2 ]
  grep -q 'latest handshake:' "$RAW/$CH-$f.txt"
  grep -q '1048576 bytes in' "$RAW/$CH-$f.txt"
  [ "$(grep -c 'sent:     69ce72daa7a5c0c2' "$RAW/$CH-$f.txt")" = 1 ]
  grep -q 'received: 69ce72daa7a5c0c2' "$RAW/$CH-$f.txt"
  grep -q '156 bytes on the wire, first byte 0x04' "$RAW/$CH-$f.txt"
  grep -q '0 copies refused, 0 too old, 0 that did not open' "$RAW/$CH-$f.txt"
done
grep -q 'tally: 19 letters opened (0 empty), 2 accepted late, 4 copies refused' "$RAW/$CH-manav.txt"
grep -q 'Packet has invalid nonce 4' "$RAW/$CH-manav.txt"
grep -q 'tally: 17 letters opened (0 empty), 0 accepted late, 6 copies refused' "$RAW/$CH-greater.txt"
grep -q 'counter 6 is not higher than the last: refused' "$RAW/$CH-greater.txt"
grep -q 'UDP, length 128' "$RAW/$CH-ekta.txt"
grep -q 'no tunnel: 50 pings' "$RAW/$CH-measure.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
cleanup
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
