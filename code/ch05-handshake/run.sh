#!/bin/sh
# Chapter 5, "The handshake": reruns every output the chapter quotes, into
# results/raw/ch05-*.txt.
#   sh code/ch05-handshake/run.sh
# The Mac part: byhand.py (the whole handshake again in Python), RFC
# 7748's X25519 vectors and the published Noise IKpsk2 vector (cargo
# test), the handshake in one process, Homebrew's `wg pubkey` against
# pouch's, and the cost. The lab VM part (vm.sh, through linux-box.sh
# run): first light against the kernel's WireGuard, Manav's copy, the
# no-mac1 quick fix, the kernel writing first, and 21 timed handshakes.
# No sudo on the Mac.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch05
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch05-run
mkdir -p "$RAW" "$SCRATCH"
cd "$CODE"
L() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }
cleanup() {
  L sh -c 'sudo pkill -f "release/pouch"; sudo pkill tcpdump' >/dev/null 2>&1 || true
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

# --- by hand, then by python3; the referees' answer sheets ---
{ header "python3 code/ch05-handshake/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --test noise, and the unit tests of x25519, noise, messages, keys"
  nice -n 19 cargo test -q -j 2 -p pouch --test noise 2>&1 | grep -E 'test result'
  nice -n 19 cargo test -j 2 -p pouch --test noise 2>&1 | grep -E '^test '
  nice -n 19 cargo test -j 2 -p pouch --lib -- x25519 noise messages keys 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"

# --- the Mac: the handshake in one process, checked against Python ---
{ header "cargo run -q --release --example ch05_handshake"; "$BIN/examples/ch05_handshake"; } >"$RAW/$CH-handshake.txt"
{ header "every value of 32 or more hex digits in ch05-handshake.txt, looked up in ch05-byhand.txt (Python)"
  n=0 bad=0
  for v in $(grep -v '^#' "$RAW/$CH-handshake.txt" | grep -o -E '[0-9a-f]{32,}'); do
    n=$((n + 1))
    grep -q "$v" "$RAW/$CH-byhand.txt" || { bad=$((bad + 1)); echo "not in Python's output: $v"; }
  done
  echo "$n values from pouch, $bad not matched by Python"
} >"$RAW/$CH-python.txt"
# The official tool's X25519 against pouch's, on the same TEST key.
WG=$(brew --prefix 2>/dev/null)/bin/wg
IRA_KEY=$(POUCH_SEED=$FIXED_SEED "$BIN/pouch" genkey ira)
{ header "POUCH_SEED=$FIXED_SEED ./target/release/pouch genkey ira; then that key into pouch pubkey and wg pubkey ($("$WG" --version | cut -d' ' -f1-2))"
  echo "private key (TEST): $IRA_KEY"
  echo "pouch pubkey: $(echo "$IRA_KEY" | "$BIN/pouch" pubkey)"
  echo "wg pubkey:    $(echo "$IRA_KEY" | "$WG" pubkey)"
} >"$RAW/$CH-pubkey.txt"
{ header "cargo run -q --release --example ch05_speed (release build, nice -n 19)"
  nice -n 19 "$BIN/examples/ch05_speed"; } >"$RAW/$CH-speed.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(wg --version | cut -d" " -f1-2)"')
sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch05-handshake/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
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
keep first-light "pouch-lab\$ sudo sh ch05-handshake/netns.sh first-light; sudo ip netns exec raghav wg show wg0; the kernel's log (dmesg, dynamic debug on)" \
  first-up.txt first-pouch.txt first-wgshow.txt first-klog.txt
keep ekta "pouch-lab\$ sudo ip netns exec ira tcpdump -n -tt -X -c 2 -i eth0 udp port 51820 (during first light)" first-ekta.txt
keep hops "pouch-lab\$ sudo ip netns exec ira tcpdump -n -tt -c 2 -i eth0 udp port 51820 (and the same in raghav), during first light" hops-ira.txt hops-raghav.txt
keep manav "pouch-lab\$ sudo sh ch05-handshake/netns.sh manav (a second after first light; tcpdump in raghav; wg show wg0 transfer before and after; the kernel's log)" \
  manav-send.txt manav-raghav.txt manav-before.txt manav-after.txt manav-klog.txt
keep nomac1 "pouch-lab\$ sudo sh ch05-handshake/netns.sh no-mac1 (tcpdump in raghav; wg show wg0; the kernel's log)" \
  nomac1-pouch.txt nomac1-raghav.txt nomac1-wgshow.txt nomac1-klog.txt
keep reverse "pouch-lab\$ sudo sh ch05-handshake/netns.sh reverse; sudo ip netns exec ira wg show wg0 (tcpdump in raghav; the kernel's log)" \
  reverse-up.txt reverse.txt reverse-ekta.txt reverse-wgshow.txt reverse-klog.txt
keep timing "pouch-lab\$ sudo sh ch05-handshake/netns.sh timing (21 handshakes, 100 ms apart)" timing.txt

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^test result: ok. 3 passed' "$RAW/$CH-test.txt"
grep -q 'test cacophony_ikpsk2_both_sides ... ok' "$RAW/$CH-test.txt"
grep -q 'test x25519::tests::rfc7748_6_1 ... ok' "$RAW/$CH-test.txt"
grep -q 'test x25519::tests::rfc7748_5_2 ... ok' "$RAW/$CH-test.txt"
grep -q '§5.3 the same: yes' "$RAW/$CH-handshake.txt"
grep -q '§5.9 both sides agree: yes' "$RAW/$CH-handshake.txt"
grep -q ' 0 not matched by Python' "$RAW/$CH-python.txt"
[ "$(sed -n 's/^pouch pubkey: //p' "$RAW/$CH-pubkey.txt")" = "$(sed -n 's/^wg pubkey: *//p' "$RAW/$CH-pubkey.txt")" ]
grep -q 'one whole handshake, both sides: median' "$RAW/$CH-speed.txt"
grep -q 'Ira got: 92 bytes from 192.0.2.2:51820, type 2: receiver index is ours, mac1 fits' "$RAW/$CH-first-light.txt"
grep -q 'transfer: 148 B received, 92 B sent' "$RAW/$CH-first-light.txt"
grep -q 'Sending handshake response to peer' "$RAW/$CH-first-light.txt"
grep -q 'UDP, length 148' "$RAW/$CH-ekta.txt"
grep -q 'UDP, length 92' "$RAW/$CH-ekta.txt"
grep -q '0x0020:  fd3a c3b8 8b3b d910 d89a db43 5a54 95cb' "$RAW/$CH-ekta.txt"
grep -q 'Invalid handshake initiation from 192.0.2.3:51820' "$RAW/$CH-manav.txt"
[ "$(grep -c 'UDP, length' "$RAW/$CH-manav.txt")" = 1 ]
grep -q 'Invalid MAC of handshake, dropping packet from 192.0.2.1:51820' "$RAW/$CH-nomac1.txt"
grep -q 'Ira: no answer from 192.0.2.2:51820 in 2 s' "$RAW/$CH-nomac1.txt"
grep -q 'latest handshake:' "$RAW/$CH-reverse.txt"
grep -q 'type 4: a sealed letter under the new keys' "$RAW/$CH-reverse.txt"
grep -q 'Ira: 21 handshakes, 21 answered' "$RAW/$CH-timing.txt"
# Letter 1 in the lab is the letter of the Mac's run, byte for byte.
grep -q 'sender index 0xb8c33afd, clock 400000006b1de00a00000000' "$RAW/$CH-first-light.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
cleanup
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
