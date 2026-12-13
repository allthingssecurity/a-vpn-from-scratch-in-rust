#!/bin/sh
# Chapter 8, "Under a flood (cookies)": reruns every output the chapter
# quotes, into results/raw/ch08-*.txt.
#   sh code/ch08-cookies/run.sh
# The Mac part: byhand.py, the unit tests (the XChaCha draft's vectors,
# the cookie's round trip), the worked cookie reply (checked line for line
# against Python) and the costs. The lab VM part (vm.sh, through
# linux-box.sh run, about 6 minutes): chapter 7's pouch under a flood;
# pouch 0.8 under the same flood with cookies, without, and with Raghav's
# limit per address; the kernel's WireGuard under the flood, both ways;
# Manav's stolen cookie; Ira's address changing. REUSE_VM=1 skips running
# vm.sh again and checks the copy of its last output (code/lab/out/ch08/vm).
# No sudo on the Mac.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch08
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch08-run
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
{ header "python3 code/ch08-cookies/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --lib -- xchacha cookie"
  nice -n 19 cargo test -j 2 -p pouch --lib -- xchacha cookie 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"
{ header "cargo run -q --release --example ch08_cookies"; "$BIN/examples/ch08_cookies"; } >"$RAW/$CH-cookies.txt"
{ header "every line of ch08-cookies.txt, looked up in ch08-byhand.txt (Python)"
  n=0 bad=0
  grep -v '^#' "$RAW/$CH-cookies.txt" >"$SCRATCH/rust.txt"
  while IFS= read -r line; do
    n=$((n + 1))
    grep -qxF "$line" "$RAW/$CH-byhand.txt" || { bad=$((bad + 1)); echo "not in Python's output: $line"; }
  done <"$SCRATCH/rust.txt"
  echo "$n lines from pouch, $bad not matched by Python"
} >"$RAW/$CH-python.txt"
{ header "cargo run -q --release --example ch08_speed (release build, nice -n 19)"
  nice -n 19 "$BIN/examples/ch08_speed"; } >"$RAW/$CH-speed.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(wg --version | cut -d" " -f1-2)"')
if [ -z "${REUSE_VM:-}" ]; then
  # chapter 7's pouch, for the wall
  rm -rf "$SCRATCH/ch07"; mkdir -p "$SCRATCH/ch07"
  git -C "$BOOK" archive ch07 code/Cargo.toml code/Cargo.lock code/rust-toolchain.toml code/pouch code/vendor |
    tar -x -C "$SCRATCH/ch07"
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch08-cookies/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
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
keep wall "pouch-lab\$ sudo env POUCH=<chapter 7's pouch> sh ch08-cookies/netns.sh wall" wall.txt
keep flood "pouch-lab\$ sudo sh ch08-cookies/netns.sh flood" flood.txt
keep flood-no-cookies "pouch-lab\$ sudo sh ch08-cookies/netns.sh flood --no-cookies" flood-no-cookies.txt
keep flood-rate-limit "pouch-lab\$ sudo sh ch08-cookies/netns.sh flood --quick-fix-rate-limit" flood-rate-limit.txt
keep flood-rate-limit-as-ira "pouch-lab\$ sudo env FROM=192.0.2.1 sh ch08-cookies/netns.sh flood --quick-fix-rate-limit" flood-rate-limit-as-ira.txt
keep flood-as-ira "pouch-lab\$ sudo env FROM=192.0.2.1 sh ch08-cookies/netns.sh flood" flood-as-ira.txt
keep kernel "pouch-lab\$ sudo sh ch08-cookies/netns.sh kernel; the kernel's log (dmesg), our peer's lines" kernel.txt kernel-klog.txt
keep kernel-reverse "pouch-lab\$ sudo sh ch08-cookies/netns.sh kernel-reverse; the kernel's log (dmesg), our peer's lines" kernel-reverse.txt kernel-reverse-klog.txt
keep steal "pouch-lab\$ sudo sh ch08-cookies/netns.sh steal" steal.txt
keep steal-ip-only "pouch-lab\$ sudo sh ch08-cookies/netns.sh steal --quick-fix-cookie-ip-only" steal-ip-only.txt
keep move "pouch-lab\$ sudo sh ch08-cookies/netns.sh move" move.txt
keep move-kernel "pouch-lab\$ sudo sh ch08-cookies/netns.sh move-kernel" move-kernel.txt

# --- the checks: the numbers the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q ' 0 not matched by Python' "$RAW/$CH-python.txt"
grep -q 'under load: mac1, mac2' "$RAW/$CH-speed.txt"
grep -q 'answered:' "$RAW/$CH-wall.txt"
grep -q 'Ira got: a cookie reply' "$RAW/$CH-flood.txt"
grep -q 'with mac2 (a cookie' "$RAW/$CH-flood.txt"
grep -q 'Ira got: letter 2' "$RAW/$CH-flood.txt"
grep -q 'answered:' "$RAW/$CH-flood-no-cookies.txt"
grep -q 'quick fix: at most 20' "$RAW/$CH-flood-rate-limit.txt"
grep -q 'answered:' "$RAW/$CH-flood-rate-limit-as-ira.txt"
grep -q 'Ira got: letter 2' "$RAW/$CH-flood-as-ira.txt"
grep -q 'length 64' "$RAW/$CH-kernel.txt"
grep -q 'Ira got: letter 2' "$RAW/$CH-kernel.txt"
grep -q 'mac2 fits' "$RAW/$CH-kernel-reverse.txt"
grep -q 'latest handshake' "$RAW/$CH-kernel-reverse.txt"
grep -q 'did not fit 192.0.2.3:51820' "$RAW/$CH-steal.txt"
grep -q 'did not fit 192.0.2.1:40000' "$RAW/$CH-steal.txt"
grep -q 'from 192.0.2.1:40000: mac2 fits' "$RAW/$CH-steal-ip-only.txt"
grep -q 'answers again at' "$RAW/$CH-move.txt"
grep -q 'unanswered: 0' "$RAW/$CH-move-kernel.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
