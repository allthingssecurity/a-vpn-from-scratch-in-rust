#!/bin/sh
# Chapter 1, "What the station Wi-Fi sees": reruns every output the chapter
# quotes, into results/raw/ch01-*.txt. The chapter itself never asks the
# reader to run this; it is for checking that the book still holds.
#   sh code/ch01-station-wifi/run.sh
# Needs the lab VM pouch-lab ("Before you start": sh code/lab/setup.sh vm).
# On the Mac it runs pouch as yourself, on 127.0.0.1 and on the Mac's own
# little network to the VM (Lima's vzNAT); no sudo on the Mac. Inside the
# VM, tcpdump runs with sudo (watching a network card needs root there).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch01
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
mkdir -p "$RAW" "$SCRATCH"
cd "$CODE"
L() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }

busy() { lsof -nP -iUDP:"$PORT_FIRST-$PORT_LAST" >/dev/null 2>&1; }
cleanup() {
  pkill -f 'target/release/pouch listen' 2>/dev/null || true
  L sh -c 'pkill -f "pouch listen"; sudo pkill tcpdump' >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: a port in $PORT_FIRST-$PORT_LAST is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2 -p pouch
POUCH="$CODE/target/release/pouch"
[ -x "$POUCH" ] || POUCH="${CARGO_TARGET_DIR:-$CODE/target}/release/pouch"
header() {
  echo "# $1"
  if [ "$2" = vm ]; then
    echo "# the lab VM: $(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m)"'), $(date -u +%Y-%m-%d)"
  else
    echo "# the Mac: macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string), $(rustc --version), $(date -u +%Y-%m-%d)"
  fi
}

# --- by hand, then by python3 ---
{ header "python3 code/ch01-station-wifi/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch packet"
  nice -n 19 cargo test -q -j 2 -p pouch packet 2>&1 | grep -E '^test |test result' ; } >"$RAW/$CH-test.txt"

# --- 1. one card on the Mac, 127.0.0.1 to 127.0.0.1 ---
"$POUCH" listen --on 127.0.0.1:"$PORT_R" --count 1 >"$SCRATCH/loopback-listen.txt" &
sleep 0.5
{ header "cargo run -q --release -- send --to 127.0.0.1:7701 \"Is Revati's proof ready?\""
  "$POUCH" send --to 127.0.0.1:"$PORT_R" "Is Revati's proof ready?"; } >"$RAW/$CH-loopback-send.txt"
wait
# The same card with nobody listening: UDP gives no receipt, so send prints
# the same two lines.
{ header "cargo run -q --release -- send --to 127.0.0.1:7701 \"Is Revati's proof ready?\" (no listener)"
  "$POUCH" send --to 127.0.0.1:"$PORT_R" "Is Revati's proof ready?"; } >"$RAW/$CH-loopback-nolistener.txt"
{ header "cargo run -q --release -- listen --on 127.0.0.1:7701"
  cat "$SCRATCH/loopback-listen.txt"; } >"$RAW/$CH-loopback-listen.txt"

# --- 2. the lab VM: copy the code in (without target/), build, listen ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VM_IP=$(L ip -4 -o address show lima0 | awk '{ split($4, a, "/"); print a[1] }')
[ -n "$VM_IP" ] || { echo "$CH: the VM has no lima0 address" >&2; exit 1; }
COPYFILE_DISABLE=1 tar -C "$BOOK" --no-xattrs --exclude target --exclude .git -cf - code |
  L sh -c 'rm -rf ~/work/ch01 && mkdir -p ~/work/ch01 && tar -xf - -C ~/work/ch01'
L sh -c 'cd ~/work/ch01/code && . ~/.cargo/env && nice -n 19 cargo build -q --release -j 2 -p pouch'

L sh -c "sudo timeout 20 tcpdump -n -X -c 3 -i lima0 udp port $PORT_R 2>&1" >"$SCRATCH/capture.txt" &
L sh -c "cd ~/work/ch01/code && timeout 20 ./target/release/pouch listen --on 0.0.0.0:$PORT_R --count 3" \
  >"$SCRATCH/vm-listen.txt" &
sleep 3
{ header "cargo run -q --release -- send --to $VM_IP:7701 \"Is Revati's proof ready?\" (then carry, then Manav's carry)"
  "$POUCH" send --to "$VM_IP:$PORT_R" "Is Revati's proof ready?"
  echo "#"
  "$POUCH" carry --to "$VM_IP:$PORT_R" send revati-v3.pdf
  echo "#"
  "$POUCH" carry --to "$VM_IP:$PORT_R" --from-port "$PORT_M" print 500 of revati-v3
} >"$RAW/$CH-mac-send.txt"
wait
{ header "pouch-lab$ ./target/release/pouch listen --on 0.0.0.0:7701" vm
  cat "$SCRATCH/vm-listen.txt"; } >"$RAW/$CH-vm-listen.txt"
{ header "pouch-lab$ sudo tcpdump -n -X -i lima0 udp port 7701" vm
  cat "$SCRATCH/capture.txt"; } >"$RAW/$CH-ekta-capture.txt"

# A name lookup, as the network sees it (the VM asks its resolver).
{ header "pouch-lab$ sudo tcpdump -n -i eth0 -c 1 udp port 53, while getent hosts www.example.com" vm
  L sh -c '(sleep 1; getent ahostsv4 www.example.com >/dev/null) &
    sudo timeout 10 tcpdump -n -i eth0 -c 1 "udp dst port 53" 2>/dev/null'; } >"$RAW/$CH-name-lookup.txt"

# --- 3. round trips: 3 runs of 200 cards, on the Mac and to the VM ---
"$POUCH" listen --on 127.0.0.1:"$PORT_R" --answer --quiet --count 600 >/dev/null &
sleep 0.5
{ header "cargo run -q --release -- roundtrip --to 127.0.0.1:7701 --count 200 (three runs)"
  for _ in 1 2 3; do "$POUCH" roundtrip --to 127.0.0.1:"$PORT_R" --count 200; done
} >"$RAW/$CH-roundtrip-mac.txt"
wait
L sh -c "cd ~/work/ch01/code && timeout 60 ./target/release/pouch listen --on 0.0.0.0:$PORT_R --answer --quiet --count 600" >/dev/null &
sleep 3
{ header "cargo run -q --release -- roundtrip --to $VM_IP:7701 --count 200 (three runs; the VM answers)"
  for _ in 1 2 3; do "$POUCH" roundtrip --to "$VM_IP:$PORT_R" --count 200; done
} >"$RAW/$CH-roundtrip-vm.txt"
wait

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^Ekta saw: 127.0.0.1:7700 to 127.0.0.1:7701, 52 bytes' "$RAW/$CH-loopback-send.txt"
grep -q "text: Is Revati's proof ready?" "$RAW/$CH-loopback-listen.txt"
[ "$(sed 1,2d "$RAW/$CH-loopback-nolistener.txt")" = "$(sed 1,2d "$RAW/$CH-loopback-send.txt")" ]
grep -q '0000  45 00 00 2e 00 00 00 00 40 11 66 ab 0a 09 00 01' "$RAW/$CH-mac-send.txt"
grep -q 'inner text: send revati-v3.pdf' "$RAW/$CH-vm-listen.txt"
grep -q 'inner text: print 500 of revati-v3' "$RAW/$CH-vm-listen.txt"
grep -q 'send.rev' "$RAW/$CH-ekta-capture.txt"
grep -q 'A? www.example.com' "$RAW/$CH-name-lookup.txt"
[ "$(grep -c '200 answered' "$RAW/$CH-roundtrip-mac.txt")" = 3 ]
[ "$(grep -c '200 answered' "$RAW/$CH-roundtrip-vm.txt")" = 3 ]
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
cleanup
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
