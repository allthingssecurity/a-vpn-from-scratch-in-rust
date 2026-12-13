#!/bin/sh
# Chapter 9, "Ira on the move (roaming and routing)": reruns every output
# the chapter quotes, into results/raw/ch09-*.txt.
#   sh code/ch09-roaming/run.sh
# The Mac part: byhand.py, the unit tests (the routing table and the
# config file), and what pouch reads in each config file. The lab VM part
# (vm.sh, through linux-box.sh run, about 6 minutes): Ira's laptop moving
# to 4G with pouch, the kernel's WireGuard and wireguard-go as Ira;
# Manav's junk and copied letters against pouch, Raghav's quick fix, and
# the kernel; cryptokey routing with two peers, the quick fix and the
# kernel; the route loop, all traffic with FwMark and DNS, wg-quick's
# rules, the DNS leak; the MTU; the config file read by wg setconf and
# wg-quick; the QR code; 10 s of iperf3 through pouch and the kernel.
# REUSE_VM=1 checks the copy of vm.sh's last output again
# (code/lab/out/ch09/vm). No sudo on the Mac.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch09
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch09-run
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

# --- by hand, then by python3; the tests; the config files ---
{ header "python3 code/ch09-roaming/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --lib -- routing config"
  nice -n 19 cargo test -j 2 -p pouch --lib -- routing config 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"
{ header "./target/release/pouch conf ch09-roaming/FILE (in code), for each file"
  for f in ira.conf ira-two.conf ira-full.conf raghav.conf; do
    (cd "$CODE" && "$BIN/pouch" conf "ch09-roaming/$f")
  done
  echo "\$ ./target/release/pouch conf ch09-roaming/ira-full.conf --strip"
  (cd "$CODE" && "$BIN/pouch" conf ch09-roaming/ira-full.conf --strip)
} >"$RAW/$CH-conf.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(wg --version | cut -d" " -f1-2)"')
if [ -z "${REUSE_VM:-}" ]; then
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch09-roaming/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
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
      cat "$V/$f"; done; } | sed -e 's#/home/[^ ]*/ch09-roaming/#ch09-roaming/#g' >"$RAW/$CH-$name.txt"
}
keep roam "pouch-lab\$ sudo sh ch09-roaming/netns.sh roam" roam.txt
keep roam-kernel "pouch-lab\$ sudo sh ch09-roaming/netns.sh roam kernel" roam-kernel.txt
keep roam-wggo "pouch-lab\$ sudo sh ch09-roaming/netns.sh roam wggo" roam-wggo.txt
keep hijack "pouch-lab\$ sudo sh ch09-roaming/netns.sh hijack" hijack.txt
keep hijack-quick-fix "pouch-lab\$ sudo sh ch09-roaming/netns.sh hijack --quick-fix-roam-any" hijack-quick-fix.txt
keep hijack-kernel "pouch-lab\$ sudo sh ch09-roaming/netns.sh hijack-kernel" hijack-kernel.txt
keep routing "pouch-lab\$ sudo sh ch09-roaming/netns.sh routing" routing.txt
keep routing-quick-fix "pouch-lab\$ sudo sh ch09-roaming/netns.sh routing quick-fix" routing-quick-fix.txt
keep routing-kernel "pouch-lab\$ sudo sh ch09-roaming/netns.sh routing-kernel; the kernel's log (dmesg), our lines" routing-kernel.txt
keep loop "pouch-lab\$ sudo sh ch09-roaming/netns.sh loop" loop.txt
keep full "pouch-lab\$ sudo sh ch09-roaming/netns.sh full" full.txt
keep full-wg-quick "pouch-lab\$ sudo sh ch09-roaming/netns.sh full-wg-quick" full-wg-quick.txt
keep dns-leak "pouch-lab\$ sudo sh ch09-roaming/netns.sh dns-leak" dns-leak.txt
keep mtu "pouch-lab\$ sudo sh ch09-roaming/netns.sh mtu" mtu.txt
keep config "pouch-lab\$ sudo sh ch09-roaming/netns.sh config" config.txt
keep qr "pouch-lab\$ qrencode -t ASCII -m 2 < ch09-roaming/phone.conf   (LAB DEMO KEY: DO NOT USE)" qr-version.txt phone-qr.txt
keep bulk "pouch-lab\$ sudo sh ch09-roaming/netns.sh bulk" bulk.txt
cp "$V/phone-qr.svg" "$SCRATCH/phone-qr.svg"

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q 'AllowedIPs = 0.0.0.0/0' "$RAW/$CH-conf.txt"
for f in roam roam-kernel roam-wggo; do
  grep -q 'unanswered: 0' "$RAW/$CH-$f.txt"
  grep -q "endpoint moves from 192.0.2.1:51820 to 203.0.113.7:51820" "$RAW/$CH-$f.txt"
done
grep -q 'no seal fits' "$RAW/$CH-hijack.txt"
grep -q 'Copy, refused' "$RAW/$CH-hijack.txt"
grep -q 'unanswered: 0' "$RAW/$CH-hijack.txt"
grep -q 'to 192.0.2.3:40000' "$RAW/$CH-hijack-quick-fix.txt"
grep -q '192.0.2.1:51820' "$RAW/$CH-hijack-kernel.txt"
grep -q 'belongs to Raghav, not Manav' "$RAW/$CH-routing.txt"
grep -q 'unallowed src IP' "$RAW/$CH-routing-kernel.txt"
grep -q '100% packet loss' "$RAW/$CH-loop.txt"
grep -q 'suppress_prefixlength 0' "$RAW/$CH-full.txt"
grep -q "Raghav's resolver got" "$RAW/$CH-full.txt"
grep -q 'lines on port 53: 0' "$RAW/$CH-full.txt"
grep -q 'fwmark 0xca6c' "$RAW/$CH-full-wg-quick.txt"
grep -q 'A? proofs.press.example' "$RAW/$CH-dns-leak.txt"
grep -q 'Message too long' "$RAW/$CH-mtu.txt"
grep -q 'length 1452' "$RAW/$CH-mtu.txt"
grep -q ' 0% packet loss' "$RAW/$CH-config.txt"
grep -q 'receiver' "$RAW/$CH-bulk.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
