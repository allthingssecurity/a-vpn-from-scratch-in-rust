#!/bin/sh
# Chapter 10, "Fast enough to forget it is there": reruns every output the
# chapter quotes, into results/raw/ch10-*.txt.
#   sh code/ch10-fast/run.sh
# The Mac part: byhand.py, the unit tests (the RFC 8439 vectors again, and
# the old and new ways against each other), and the speed example (seal
# and open in one process). It runs first and alone: no VM benchmark runs
# while the Mac measures. The lab VM part (vm.sh, through linux-box.sh
# run, about 20 minutes): the speed example in the VM, perf before and
# after, one improvement at a time, the table (chapter 9's pouch, this
# chapter's, wireguard-go and the kernel, TCP and UDP, 5 runs each),
# pings under load, pouch against the referees both ways round (mix),
# and Manav's copies under load. Chapter 9's pouch is built in the VM
# from `git archive ch09`. REUSE_VM=1 checks the copy of
# vm.sh's last output again (code/lab/out/ch10/vm). No sudo on the Mac.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch10
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch10-run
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

# --- by hand, then by python3; the tests; the speed on the Mac ---
{ header "python3 code/ch10-fast/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --lib -- chacha20 poly1305 aead transport"
  nice -n 19 cargo test -j 2 -p pouch --lib -- chacha20 poly1305 aead transport 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"
if [ -z "${REUSE_VM:-}" ] || [ ! -s "$RAW/$CH-speed-mac.txt" ]; then
  { header "cargo run --release --example ch10_speed (nothing else measuring)"
    nice -n 5 "$BIN/examples/ch10_speed"; } >"$RAW/$CH-speed-mac.txt"
fi

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(nproc) processors, $(wg --version | cut -d" " -f1-2), $(iperf3 --version | head -n 1 | cut -d" " -f1-2), $(perf --version)"')
if [ -z "${REUSE_VM:-}" ]; then
  rm -rf "$SCRATCH/ch09-src"; mkdir -p "$SCRATCH/ch09-src"
  git -C "$BOOK" archive ch09 code | tar -x -C "$SCRATCH/ch09-src"
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch10-fast/vm.sh $VMOUT code/lab/out/$CH/ch09-src/code" >"$SCRATCH/vm.log" 2>&1 ||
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
      cat "$V/$f"; done; } | sed -e 's#/home/[^ ]*/ch10-fast/#ch10-fast/#g' >"$RAW/$CH-$name.txt"
}
keep versions "pouch-lab\$ /tmp/pouch-0.9 --version; ./target/release/pouch --version" before-version.txt
keep speed-vm "pouch-lab\$ cargo run --release --example ch10_speed" speed-vm.txt
keep profile-before "pouch-lab\$ sudo sh ch10-fast/netns.sh profile before" profile-before.txt
keep profile-after "pouch-lab\$ sudo sh ch10-fast/netns.sh profile pouch" profile-after.txt
keep steps "pouch-lab\$ sudo sh ch10-fast/netns.sh steps" steps.txt
keep table "pouch-lab\$ sudo sh ch10-fast/netns.sh table" table.txt
keep ping-load "pouch-lab\$ sudo sh ch10-fast/netns.sh ping-load" ping-load.txt
keep mix "pouch-lab\$ sudo sh ch10-fast/netns.sh mix" mix.txt
keep manav "pouch-lab\$ sudo FLAGS=\"--workers 2\" sh ch10-fast/netns.sh manav" manav.txt

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q 'rfc8439_a_3_corner_cases ... ok' "$RAW/$CH-test.txt"
grep -q 'pouch 0.9.0' "$RAW/$CH-versions.txt"
grep -q 'pouch 0.10.0' "$RAW/$CH-versions.txt"
grep -q 'seal .* times as fast' "$RAW/$CH-speed-mac.txt"
grep -q 'chacha20' "$RAW/$CH-profile-before.txt"
for i in before pouch wggo kernel; do
  grep -q "^$i tcp .*median" "$RAW/$CH-table.txt"
  grep -q "^$i udp .*median" "$RAW/$CH-table.txt"
done
grep -q 'while iperf3 sends' "$RAW/$CH-ping-load.txt"
# every copy Manav sent from Ira is refused, and nothing is too old
twice=$(sed -n 's/^Manav, Ira to Raghav: \([0-9]*\) letters sent twice.*/\1/p' "$RAW/$CH-manav.txt")
grep -q "letters opened .* $twice copies refused, 0 too old" "$RAW/$CH-manav.txt"
# pouch 0.10 and the referees, both ways round: 5 of 5 pings each time
[ "$(grep -c '5 packets transmitted, 5 received' "$RAW/$CH-mix.txt")" = 4 ]
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
