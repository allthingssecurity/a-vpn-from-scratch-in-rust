#!/bin/sh
# Chapter 3, "Sealing the pouch (ChaCha20-Poly1305)": reruns every output
# the chapter quotes, into results/raw/ch03-*.txt.
#   sh code/ch03-seal/run.sh
# The Mac part: byhand.py, every RFC 8439 vector (cargo test), the seal on
# real bytes, and the speed of sealing. The lab VM part (vm.sh, through
# linux-box.sh run): the sealed tunnel between namespaces, with sudo
# inside the VM. No sudo on the Mac: nothing here opens a network card.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch03
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch03-run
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

# --- by hand, then by python3; the referees' answer sheet ---
{ header "python3 code/ch03-seal/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch --test rfc8439 (and the unit tests of chacha20, poly1305, aead)"
  nice -n 19 cargo test -q -j 2 -p pouch --test rfc8439 2>&1 | grep -E 'test result'
  nice -n 19 cargo test -j 2 -p pouch --test rfc8439 2>&1 | grep -E '^test '
  nice -n 19 cargo test -j 2 -p pouch --lib -- chacha20 poly1305 aead 2>&1 | grep -E '^test |test result'
} >"$RAW/$CH-test.txt"
# Python's cryptography package, if it happens to be installed (never
# installed by this script), as one more referee on the 2.8.2 vector.
{ header "python3 -c 'from cryptography...ChaCha20Poly1305' (only if installed)"
  python3 - <<'PY' 2>&1 || true
try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError:
    print("cryptography is not installed here; skipped (nothing was installed)")
else:
    k = bytes(range(0x80, 0xa0))
    n = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    out = ChaCha20Poly1305(k).encrypt(n, pt, aad)
    print("cryptography: tag", out[-16:].hex())
PY
} >"$RAW/$CH-python-cryptography.txt"

# --- the Mac: the seal on real bytes, and how fast it is ---
{ header "cargo run -q --release --example ch03_seal"; "$BIN/examples/ch03_seal"; } >"$RAW/$CH-seal.txt"
{ header "cargo run -q --release --example ch03_speed (release build, nice -n 19)"
  nice -n 19 "$BIN/examples/ch03_speed"; } >"$RAW/$CH-speed.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m)"')
sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch03-seal/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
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
keep naked "pouch-lab$ sudo env NAKED=1 sh ch03-seal/netns.sh up; sudo ip netns exec ira ping -c 1 10.9.0.2 (Ekta: tcpdump -n -X -i eth0 udp port 7701 in ira)" \
  naked-up.txt naked-ping.txt naked-ekta.txt naked-ira.txt
keep tunnel "pouch-lab$ sudo sh ch03-seal/netns.sh up; sudo ip netns exec ira ping -c 3 10.9.0.2" \
  sealed-up.txt sealed-ping.txt sealed-ira.txt sealed-raghav.txt
keep ekta "pouch-lab$ sudo ip netns exec ira tcpdump -n -X -c 2 -i eth0 udp port 7701 (during the three pings)" sealed-ekta.txt
keep restart "pouch-lab$ sudo sh ch03-seal/netns.sh down; sudo sh ch03-seal/netns.sh up; sudo ip netns exec ira ping -c 1 10.9.0.2 (Ekta: tcpdump -n -X -c 1 -i eth0 udp port 7701 in ira)" \
  restart-ekta.txt restart-ping.txt restart-ira.txt
keep hops "pouch-lab$ sudo ip netns exec ira tcpdump -n -tt -i any -c 4 'icmp or udp' (and the same in raghav), during the first ping" hops-ira.txt hops-raghav.txt
keep manav "pouch-lab$ sudo env IRA_PEER=192.0.2.3:7702 sh ch03-seal/netns.sh up; sudo ip netns exec manav ./target/release/pouch tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 --set 44=4d; sudo ip netns exec ira ping -c 2 10.9.0.2" \
  manav-tamper.txt manav-ping.txt manav-ira.txt manav-raghav.txt
keep mtu "pouch-lab$ sudo sh ch03-seal/netns.sh up; sudo ip netns exec ira ping -c 1 -s \$((1448 - 28)) 10.9.0.2" \
  mtu-link.txt mtu-ping.txt mtu-ira.txt mtu-raghav.txt
keep timing "pouch-lab$ sudo ip netns exec ira ping -c 50 -i 0.05 10.9.0.2, naked then sealed, three runs each (pouch --quiet)" timing.txt

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^test result: ok. 30 passed' "$RAW/$CH-test.txt"
grep -q 'Raghav.s box reads: send revati-v1.pdf' "$RAW/$CH-seal.txt"
grep -q 'make border 1.5 mm' "$RAW/$CH-seal.txt"
grep -q "Manav's v1: refused: the seal does not fit" "$RAW/$CH-seal.txt"
grep -q "label changed to 'to: the bank!': refused" "$RAW/$CH-seal.txt"
grep -q 'seal  1448-byte cards: median' "$RAW/$CH-speed.txt"
grep -q 'UDP, length 84' "$RAW/$CH-naked.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-tunnel.txt"
grep -q 'sealed with counter 0: 8 + 84 + 16 = 108 bytes' "$RAW/$CH-tunnel.txt"
grep -q "Raghav's box got: 108 bytes from 192.0.2.1:7700, counter 0: the seal fits" "$RAW/$CH-tunnel.txt"
grep -q 'IP 192.0.2.1.7700 > 192.0.2.2.7701: UDP, length 108' "$RAW/$CH-ekta.txt"
grep -q 'counter 0, then 100 bytes she cannot read' "$RAW/$CH-restart.txt"
grep -q 'byte 44 was' "$RAW/$CH-manav.txt"
grep -q 'Raghav refused 108 bytes from 192.0.2.3:7702, counter 0: the seal does not fit' "$RAW/$CH-manav.txt"
grep -q '2 packets transmitted, 0 received' "$RAW/$CH-manav.txt"
grep -q 'mtu 1448' "$RAW/$CH-mtu.txt"
grep -q '1 packets transmitted, 1 received' "$RAW/$CH-mtu.txt"
grep -q 'Ekta saw: 192.0.2.1:7700 to 192.0.2.2:7701, 1500 bytes on the wire' "$RAW/$CH-mtu.txt"
[ "$(grep -c '50 replies' "$RAW/$CH-timing.txt")" = 6 ]
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
cleanup
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
