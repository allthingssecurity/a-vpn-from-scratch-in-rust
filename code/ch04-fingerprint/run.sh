#!/bin/sh
# Chapter 4, "A fingerprint machine (BLAKE2s, and HMAC over it)": reruns
# every output the chapter quotes, into results/raw/ch04-*.txt.
#   sh code/ch04-fingerprint/run.sh
# The Mac part: byhand.py (Python's own hashlib and hmac), RFC 7693's
# vectors, the BLAKE2 reference answers and wireguard-go's KDF values
# (cargo test), the fingerprints on real bytes, and their speed. The lab
# VM part (vm.sh, through linux-box.sh run): wireguard-go's own KDF test
# at the pinned commit, and the tunnel with one secret and a salt per
# start, between namespaces, with sudo inside the VM. No sudo on the Mac.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch04
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch04-run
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
{ header "python3 code/ch04-fingerprint/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --test rfc7693 --test kdf (and the unit tests of blake2s, hmac, kdf)"
  nice -n 19 cargo test -q -j 2 -p pouch --test rfc7693 --test kdf 2>&1 | grep -E 'test result'
  nice -n 19 cargo test -j 2 -p pouch --test rfc7693 --test kdf 2>&1 | grep -E '^test '
  nice -n 19 cargo test -j 2 -p pouch --lib -- blake2s hmac kdf 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"

# --- the Mac: fingerprints on real bytes, checked against Python ---
{ header "cargo run -q --release --example ch04_fingerprint"; "$BIN/examples/ch04_fingerprint"; } >"$RAW/$CH-fingerprint.txt"
# Every 32-byte value pouch printed must be one Python printed too.
{ header "every 64-hex-digit value in ch04-fingerprint.txt, looked up in ch04-byhand.txt (Python's hashlib and hmac)"
  n=0 bad=0
  for v in $(grep -v '^#' "$RAW/$CH-fingerprint.txt" | grep -o -E '[0-9a-f]{64}'); do
    n=$((n + 1))
    grep -q "$v" "$RAW/$CH-byhand.txt" || { bad=$((bad + 1)); echo "not in Python's output: $v"; }
  done
  echo "$n values from pouch, $bad not matched by Python"
} >"$RAW/$CH-python.txt"
{ header "cargo run -q --release --example ch04_speed (release build, nice -n 19)"
  nice -n 19 "$BIN/examples/ch04_speed"; } >"$RAW/$CH-speed.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m)"')
# wireguard-go's own KDF test, in its own language, at the pinned commit.
{ header "pouch-lab\$ cd ~/referees/wireguard-go && go test -v -run TestKDF ./device/ (commit $(L sh -c 'git -C ~/referees/wireguard-go rev-parse --short HEAD'))" vm
  L sh -c 'cd ~/referees/wireguard-go && nice -n 19 go test -p 2 -count=1 -v -run TestKDF ./device/ 2>&1 | grep -E "^(=== RUN|--- |PASS|FAIL|ok)"' | sed 's/[0-9.]*s$/(time)/'
} >"$RAW/$CH-wggo-kdf.txt"
sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch04-fingerprint/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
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
keep wall "pouch-lab\$ sudo sh ch03-seal/netns.sh up; sudo ip netns exec ira ping -c 1 10.9.0.2; sudo sh ch03-seal/netns.sh down; and the same again (Ekta: tcpdump -n -X -c 1 -i eth0 udp port 7701 in ira)" \
  wall1-ekta.txt wall2-ekta.txt
keep tunnel "pouch-lab\$ sudo sh ch04-fingerprint/netns.sh up; sudo ip netns exec ira ping -c 3 10.9.0.2" \
  salted-up.txt salted-ping.txt salted-ira.txt salted-raghav.txt
keep ekta "pouch-lab\$ sudo ip netns exec ira tcpdump -n -X -c 2 -i eth0 udp port 7701 (during the three pings)" salted-ekta.txt
keep restart "pouch-lab\$ sudo sh ch04-fingerprint/netns.sh down; sudo sh ch04-fingerprint/netns.sh up; sudo ip netns exec ira ping -c 1 10.9.0.2; twice (Ekta: tcpdump -n -X -c 1 -i eth0 udp port 7701 in ira)" \
  restart1-ekta.txt restart1-ira.txt restart1-raghav.txt restart2-ekta.txt restart2-ira.txt restart2-raghav.txt
keep hops "pouch-lab\$ sudo ip netns exec ira tcpdump -n -tt -i any -c 4 'icmp or udp' (and the same in raghav), during the first ping" hops-ira.txt hops-raghav.txt
keep manav "pouch-lab\$ sudo env IRA_PEER=192.0.2.3:7702 sh ch04-fingerprint/netns.sh up; sudo ip netns exec manav ./target/release/pouch tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 --set 0=00; sudo ip netns exec ira ping -c 2 10.9.0.2" \
  manav-tamper.txt manav-ping.txt manav-ira.txt manav-raghav.txt
keep mtu "pouch-lab\$ sudo sh ch04-fingerprint/netns.sh up; sudo ip netns exec ira ping -c 1 -s \$((1432 - 28)) 10.9.0.2" \
  mtu-link.txt mtu-ping.txt mtu-ira.txt mtu-raghav.txt

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^test result: ok. 4 passed' "$RAW/$CH-test.txt"
grep -q '^test result: ok. 2 passed' "$RAW/$CH-test.txt"
grep -q '50 8c 5e 8c 32 7c 14 e2 e1 a7 2b a3 4e eb 45 2f 37 45 8b 20 9e d6 3a 29 4d 99 9b 4c 86 67 59 82' "$RAW/$CH-fingerprint.txt"
grep -q 'τ1 = HMAC(τ0, 01):      6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633' "$RAW/$CH-fingerprint.txt"
grep -q "the Go version's t0 is 6f0e5ad3...: not the same" "$RAW/$CH-fingerprint.txt"
grep -q ' 0 not matched by Python' "$RAW/$CH-python.txt"
grep -q 'BLAKE2s  1448-byte pieces: median' "$RAW/$CH-speed.txt"
grep -q -- '--- PASS: TestKDF' "$RAW/$CH-wggo-kdf.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-tunnel.txt"
grep -q 'sealed with counter 0: 16 + 8 + 84 + 16 = 124 bytes' "$RAW/$CH-tunnel.txt"
grep -q 'Ekta saw: 192.0.2.1:7700 to 192.0.2.2:7701, 152 bytes on the wire' "$RAW/$CH-tunnel.txt"
grep -q 'Kdf2(salt, secret) made its keys' "$RAW/$CH-tunnel.txt"
grep -q 'IP 192.0.2.1.7700 > 192.0.2.2.7701: UDP, length 124' "$RAW/$CH-ekta.txt"
[ "$(grep -c 'UDP, length 108' "$RAW/$CH-wall.txt")" = 2 ]
[ "$(grep -c 'UDP, length 124' "$RAW/$CH-restart.txt")" = 2 ]
grep -q 'Raghav refused 124 bytes from 192.0.2.3:7702, counter 0: the seal does not fit' "$RAW/$CH-manav.txt"
grep -q '2 packets transmitted, 0 received' "$RAW/$CH-manav.txt"
grep -q 'mtu 1432' "$RAW/$CH-mtu.txt"
grep -q '1 packets transmitted, 1 received' "$RAW/$CH-mtu.txt"
grep -q 'Ekta saw: 192.0.2.1:7700 to 192.0.2.2:7701, 1500 bytes on the wire' "$RAW/$CH-mtu.txt"
# The two starts' salts differ, so their first cards differ.
s1=$(grep -o 'this start.s salt [0-9a-f]*' "$V/restart1-ira.txt")
s2=$(grep -o 'this start.s salt [0-9a-f]*' "$V/restart2-ira.txt")
[ -n "$s1" ] && [ "$s1" != "$s2" ]
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
cleanup
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
