#!/bin/sh
# Chapter 7, "Keys that change every two minutes": reruns every output the
# chapter quotes, into results/raw/ch07-*.txt.
#   sh code/ch07-timers/run.sh
# The Mac part: byhand.py, the unit tests of timers.rs, the example's
# numbers and key slots (checked line for line against Python), and the
# costs. The lab VM part (vm.sh, through linux-box.sh run, about 22
# minutes): chapter 6's pouch for 200 s; pouch against the kernel's
# WireGuard and wireguard-go for 200 s each, both directions; Manav
# dropping letters 1; giving up; keepalives; the far clock; the stolen
# laptop. REUSE_VM=1 skips running vm.sh again and checks the copy of its
# last output (code/lab/out/ch07/vm). No sudo on the Mac.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch07
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch07-run
mkdir -p "$RAW" "$SCRATCH"
cd "$CODE"
L() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }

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
{ header "python3 code/ch07-timers/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --lib -- timers messages"
  nice -n 19 cargo test -j 2 -p pouch --lib -- timers messages 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"
{ header "cargo run -q --release --example ch07_timers"; "$BIN/examples/ch07_timers"; } >"$RAW/$CH-timers.txt"
{ header "every line of ch07-timers.txt, looked up in ch07-byhand.txt (Python)"
  n=0 bad=0
  grep -v '^#' "$RAW/$CH-timers.txt" >"$SCRATCH/rust.txt"
  while IFS= read -r line; do
    n=$((n + 1))
    grep -qxF "$line" "$RAW/$CH-byhand.txt" || { bad=$((bad + 1)); echo "not in Python's output: $line"; }
  done <"$SCRATCH/rust.txt"
  echo "$n lines from pouch, $bad not matched by Python"
} >"$RAW/$CH-python.txt"
{ header "cargo run -q --release --example ch07_speed (release build, nice -n 19)"
  nice -n 19 "$BIN/examples/ch07_speed"; } >"$RAW/$CH-speed.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(wg --version | cut -d" " -f1-2), wireguard-go $($HOME/referees/wireguard-go/wireguard-go --version | head -1 | cut -d" " -f2)"')
if [ -z "${REUSE_VM:-}" ]; then
  # chapter 6's pouch, for the wall
  rm -rf "$SCRATCH/ch06"; mkdir -p "$SCRATCH/ch06"
  git -C "$BOOK" archive ch06 code/Cargo.toml code/Cargo.lock code/rust-toolchain.toml code/pouch code/vendor |
    tar -x -C "$SCRATCH/ch06"
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch07-timers/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
    { cat "$SCRATCH/vm.log" >&2; exit 1; }
  grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  rm -rf "$SCRATCH/vm"
  "$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
fi
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILES...
  name=$1 cmd=$2; shift 2
  { header "$cmd" vm; for f in "$@"; do
      [ $# -gt 1 ] && echo "## $f"
      cat "$V/$f"; done; } >"$RAW/$CH-$name.txt"
}
keep wall "pouch-lab\$ sudo env POUCH=<chapter 6's pouch> sh ch07-timers/netns.sh wall; the kernel's log (dmesg)" wall.txt wall-klog.txt
keep long-kernel "pouch-lab\$ sudo sh ch07-timers/netns.sh long-kernel; the kernel's log (dmesg)" long-kernel.txt long-kernel-klog.txt
keep long-kernel-reverse "pouch-lab\$ sudo sh ch07-timers/netns.sh long-kernel-reverse" long-kernel-reverse.txt
keep long-wggo "pouch-lab\$ sudo sh ch07-timers/netns.sh long-wggo" long-wggo.txt
keep long-wggo-reverse "pouch-lab\$ sudo sh ch07-timers/netns.sh long-wggo-reverse" long-wggo-reverse.txt
keep thief-long "pouch-lab\$ ch07_thief laptop-keys.txt ekta-long.pcap (after long-kernel)" thief-long.txt
keep drop "pouch-lab\$ sudo sh ch07-timers/netns.sh drop" drop.txt
keep drop-kernel "pouch-lab\$ sudo sh ch07-timers/netns.sh drop-kernel; the kernel's log (dmesg)" drop-kernel.txt drop-kernel-klog.txt
keep giveup "pouch-lab\$ sudo sh ch07-timers/netns.sh giveup" giveup.txt
keep quiet "pouch-lab\$ sudo sh ch07-timers/netns.sh quiet" quiet.txt
keep clock "pouch-lab\$ sudo sh ch07-timers/netns.sh clock; the kernel's log (dmesg)" clock.txt clock-klog.txt
keep thief "pouch-lab\$ sudo sh ch07-timers/netns.sh thief" thief.txt
keep thief-keep "pouch-lab\$ sudo sh ch07-timers/netns.sh thief --quick-fix-keep-keys" thief-keep.txt

# --- the checks: the numbers the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q ' 0 not matched by Python' "$RAW/$CH-python.txt"
grep -q 'refuse a stranger' "$RAW/$CH-speed.txt"
grep -q 'the first unanswered at 18' "$RAW/$CH-wall.txt"
for f in long-kernel long-kernel-reverse long-wggo long-wggo-reverse; do
  grep -q '1000 packets transmitted, 1000 received' "$RAW/$CH-$f.txt"
  grep -q 'at 190 s' "$RAW/$CH-$f.txt"
done
grep -q 'the keys are 12[0-9.]* s old' "$RAW/$CH-long-kernel.txt"
grep -q 'wiped the keys' "$RAW/$CH-long-kernel.txt"
grep -q 'still shut' "$RAW/$CH-thief-long.txt"
grep -q 'sent letter 1 (try 4)' "$RAW/$CH-drop.txt"
grep -q 'letter 2, 92 bytes' "$RAW/$CH-drop.txt"
grep -q 'gave up after 18 letters 1' "$RAW/$CH-giveup.txt"
grep -q 'a keepalive: letters came in' "$RAW/$CH-quiet.txt"
grep -q 'Invalid handshake initiation from 192.0.2.1' "$RAW/$CH-clock.txt"
grep -q 'more than 600 s ahead' "$RAW/$CH-clock.txt"
grep -q 'still shut: none' "$RAW/$CH-thief-keep.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
