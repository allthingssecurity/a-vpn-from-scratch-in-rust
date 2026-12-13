#!/bin/sh
# Chapter 12, "Hole punching": reruns every output the chapter quotes,
# into results/raw/ch12-*.txt.
#   sh code/ch12-hole-punching/run.sh
# The Mac part: byhand.py, the tests (the meeting point, the knocks,
# PersistentKeepalive in the timers and the config reader), and what
# pouch now reads in a config file with PersistentKeepalive.
# The lab VM part (vm.sh, through linux-box.sh run, about 12 minutes):
# the knocks through chapter 11's gates, the tunnel through the hole, a
# strict gate, the success matrix, IPv6 behind a stateful wall, the
# kernel's WireGuard through the hole, Raghav's two quick fixes, and the
# door that closes without a persistent keepalive. No sudo on the Mac.
# REUSE_VM=1 checks the copy of vm.sh's last output again.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch12
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch12-run
mkdir -p "$RAW" "$SCRATCH"
cd "$CODE"
L() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }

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

# --- by hand, then by python3; the tests; the config reader ---
{ header "python3 code/ch12-hole-punching/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p pouch --lib -- punch persistent"
  nice -n 19 cargo test --release -j 2 -p pouch --lib -- punch persistent 2>&1 |
    grep -E '^test [a-z0-9_]+::|test result: ok. [1-9]'
} >"$RAW/$CH-test.txt"
{ header "cargo run -q --release -- conf ch12-hole-punching/ira-keepalive.conf --strip"
  "$BIN/pouch" conf ch12-hole-punching/ira-keepalive.conf --strip | sed 's/^PrivateKey = .*/PrivateKey = (test key, hidden here)/'
} >"$RAW/$CH-conf.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(nft --version | cut -d" " -f1-2), wireguard-tools $(dpkg-query -W -f "\${Version}" wireguard-tools)"')
if [ -z "${REUSE_VM:-}" ]; then
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch12-hole-punching/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
    { cat "$SCRATCH/vm.log" >&2; exit 1; }
  grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  rm -rf "$SCRATCH/vm"
  "$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
fi
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILE
  { header "$2" vm; cat "$V/$3"; } | sed -e 's#/home/[^ ]*/ch12-hole-punching/#ch12-hole-punching/#g' >"$RAW/$CH-$1.txt"
}
S="pouch-lab\$ sudo sh ch12-hole-punching/netns.sh"
keep punch "$S punch" punch.txt
keep tunnel "$S tunnel" tunnel.txt
keep punch-strict "$S punch provider" punch-strict.txt
keep matrix "$S matrix 3" matrix.txt
keep ipv6 "$S ipv6" ipv6.txt
keep kernel "$S kernel" kernel.txt
keep kernel-pouch-starts "$S kernel-pouch-starts" kernel-pouch-starts.txt
keep one-punch "$S one-punch 1" one-punch.txt
keep one-punch-late "$S one-punch 35" one-punch-late.txt
keep door-none "$S door ira.conf 140" door-none.txt
keep door-keepalive "$S door ira-keepalive.conf 140" door-keepalive.txt
keep door-every-second "$S door ira-every-second.conf 60" door-every-second.txt

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q 'meeting_point_waits_then_tells_both_at_once ... ok' "$RAW/$CH-test.txt"
grep -q 'persistent_keepalive_after_25_s_either_way ... ok' "$RAW/$CH-test.txt"
grep -q 'PersistentKeepalive = 25' "$RAW/$CH-conf.txt"
grep -q 'pouch 0.12.0' "$V/version.txt"
grep -q 'the hole is open both ways' "$RAW/$CH-punch.txt"
grep -q "The provider's gate turned away at its own door: 1 letters, 56 bytes" "$RAW/$CH-punch.txt"
grep -q 'at the same moment' "$RAW/$CH-punch.txt"
grep -q '3 packets transmitted, 2 received' "$RAW/$CH-tunnel.txt"
grep -q 'no knock got through either way' "$RAW/$CH-punch-strict.txt"
grep -q 'a new line for every destination' "$RAW/$CH-punch-strict.txt"
grep -q "Ekta's box ordinary, the provider's ordinary, trial 3: Ira's knocks in: 1[45] of 15" "$RAW/$CH-matrix.txt"
[ "$(grep -c 'provider.s strict.*knocks in: 0 of 15; Raghav.s knocks in: 0 of 15' "$RAW/$CH-matrix.txt")" = 6 ]
grep -q 'IPv6 wall turned away: 3 letters, 228 bytes' "$RAW/$CH-ipv6.txt"
grep -q '3 packets transmitted, 2 received' "$RAW/$CH-ipv6.txt"
grep -q 'persistent keepalive: every 25 seconds' "$RAW/$CH-kernel.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-kernel.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-kernel-pouch-starts.txt"
grep -q 'latest handshake' "$RAW/$CH-kernel-pouch-starts.txt"
grep -q 'no knock got through either way' "$RAW/$CH-one-punch-late.txt"
grep -q '3 packets transmitted, 0 received' "$RAW/$CH-door-none.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-door-keepalive.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-door-every-second.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
