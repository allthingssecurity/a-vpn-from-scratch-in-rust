#!/bin/sh
# Chapter 11, "Ganpat kaka's register (NAT)": reruns every output the
# chapter quotes, into results/raw/ch11-*.txt.
#   sh code/ch11-nat/run.sh
# The Mac part: byhand.py, stun.rs's tests (RFC 5769's test messages),
# and one STUN question over 127.0.0.1 (Tanvi's server on 7703, Raghav's
# side on 7701: no gate, so the answer is the address it asked from).
# The lab VM part (vm.sh, through linux-box.sh run, about 4 minutes): the
# two gates in namespaces, their registers, how long a line lasts, Ira's
# first letter, Raghav's quick fix, STUN in both nftables modes, Ubuntu's
# stun-client against our server, and the wall. No sudo on the Mac.
# REUSE_VM=1 checks the copy of vm.sh's last output again.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch11
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch11-run
mkdir -p "$RAW" "$SCRATCH"
cd "$CODE"
L() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }

busy() { lsof -nP -iUDP:"$PORT_FIRST-$PORT_LAST" >/dev/null 2>&1; }
cleanup() { pkill -f 'release/pouch stun-server --on 127.0.0.1' 2>/dev/null || true; }
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: a port in $PORT_FIRST-$PORT_LAST is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2 -p pouch --bins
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

# --- by hand, then by python3; the tests; one question on the Mac ---
{ header "python3 code/ch11-nat/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p pouch --lib stun"
  nice -n 19 cargo test --release -j 2 -p pouch --lib stun 2>&1 | grep -E '^test [a-z0-9_]+::|test result: ok. [1-9]'
} >"$RAW/$CH-test.txt"
{ header "cargo run -q --release -- stun --server 127.0.0.1:7703 --on 127.0.0.1:$PORT_R (a second shell: stun-server --on 127.0.0.1:7703)"
  "$BIN/pouch" stun-server --on "$PARTY_HOST:$PORT_STUN" --count 1 --as "Tanvi's STUN server" >"$SCRATCH/mac-server.txt" &
  sleep 0.3
  POUCH_SEED=$FIXED_SEED "$BIN/pouch" stun --server "$PARTY_HOST:$PORT_STUN" --on "$PARTY_HOST:$PORT_R" --as "Raghav's box"
  wait
  cat "$SCRATCH/mac-server.txt"; } >"$RAW/$CH-mac.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(nft --version | cut -d" " -f1-2), $(conntrack --version | cut -d" " -f1-2)"')
if [ -z "${REUSE_VM:-}" ]; then
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch11-nat/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
    { cat "$SCRATCH/vm.log" >&2; exit 1; }
  grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  rm -rf "$SCRATCH/vm"
  "$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
fi
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILE
  { header "$2" vm; cat "$V/$3"; } | sed -e 's#/home/[^ ]*/ch11-nat/#ch11-nat/#g' >"$RAW/$CH-$1.txt"
}
keep register "pouch-lab\$ sudo sh ch11-nat/netns.sh register" register.txt
keep lifetime "pouch-lab\$ sudo sh ch11-nat/netns.sh lifetime" lifetime.txt
keep first-letter "pouch-lab\$ sudo sh ch11-nat/netns.sh first-letter" first-letter.txt
keep quick-fix "pouch-lab\$ sudo sh ch11-nat/netns.sh quick-fix" quick-fix.txt
keep stun "pouch-lab\$ sudo sh ch11-nat/netns.sh stun" stun.txt
keep stun-strict "pouch-lab\$ sudo sh ch11-nat/netns.sh stun --strict" stun-strict.txt
keep referee "pouch-lab\$ sudo sh ch11-nat/netns.sh referee" referee.txt
keep wall "pouch-lab\$ sudo sh ch11-nat/netns.sh wall" wall.txt

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q 'test result: ok. 9 passed' "$RAW/$CH-test.txt"
grep -q 'rfc5769_ipv4_response ... ok' "$RAW/$CH-test.txt"
grep -q 'rfc5769_ipv6_response ... ok' "$RAW/$CH-test.txt"
grep -q 'saw it: 127.0.0.1:7701' "$RAW/$CH-mac.txt"
grep -q 'pouch 0.11.0' "$V/version.txt"
grep -q 'saw it: 198.51.100.7:51820' "$RAW/$CH-register.txt"
grep -q 'src=192.168.1.10 dst=192.0.2.50 sport=51820 dport=3478 src=192.0.2.50 dst=100.64.7.2' "$RAW/$CH-register.txt"
grep -q 'after 30 s: the line is gone' "$RAW/$CH-lifetime.txt"
grep -q 'ASSURED' "$RAW/$CH-lifetime.txt"
grep -q 'Ira: no answer from 198.51.100.7:51820' "$RAW/$CH-first-letter.txt"
grep -q "The provider's gate turned away at its own door: 1 letters, 176 bytes" "$RAW/$CH-first-letter.txt"
grep -q "Ganpat kaka's gate turned away at its own door: 0 letters" "$RAW/$CH-first-letter.txt"
grep -q 'Ira got: 92 bytes from 100.64.7.2:51820' "$RAW/$CH-quick-fix.txt"
grep -q 'Ira: no answer from 198.51.100.7:51820' "$RAW/$CH-quick-fix.txt"
grep -q 'endpoint-independent mapping' "$RAW/$CH-stun.txt"
grep -q 'endpoint-dependent mapping' "$RAW/$CH-stun-strict.txt"
grep -q "The provider's gate turned away at its own door: 1 letters" "$RAW/$CH-stun.txt"
grep -q 'Raghav.s box got: .* from 192.0.2.50:3478' "$RAW/$CH-stun.txt"
grep -q "Ekta's Wi-Fi box turned away at its own door: 1 letters" "$RAW/$CH-wall.txt"
grep -q "Ira's laptop got: 0 letters" "$RAW/$CH-wall.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
