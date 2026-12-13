#!/bin/sh
# Chapter 15, "A lock for 2040": reruns every output the chapter quotes,
# into results/raw/ch15-*.txt.
#   sh code/ch15-post-quantum/run.sh
# The Mac part: byhand.py, pqpsk's tests, NIST's ACVP files through the
# vendored bedrock (sh code/lab/setup.sh acvp fetches them), the timings,
# and the exchange itself on loopback (ports 7700 and 7701, two
# `pouch pq-psk` processes, keys printed, not installed). No sudo.
# The lab VM part (vm.sh, through linux-box.sh run, about 7 minutes): four
# recordings for Manav's pretend quantum computer, and the kernel's
# WireGuard with its slot filled by `pouch pq-psk`, both directions.
# REUSE_VM=1 checks the copy of vm.sh's last output again.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch15
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch15-run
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

# --- by hand, then by python3; the tests; the referee; the timings ---
{ header "python3 code/ch15-post-quantum/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p pouch --lib -- pqpsk"
  nice -n 19 cargo test --release -j 2 -p pouch --lib -- pqpsk 2>&1 |
    grep -E '^test [a-z0-9_]+::|test result: ok. [1-9]'
} >"$RAW/$CH-test.txt"
[ -d "$ACVP_DIR/ML-KEM-keyGen-FIPS203" ] || { echo "$CH: no ACVP files: sh code/lab/setup.sh acvp" >&2; exit 1; }
{ header "cargo test --release -p bedrock --test mlkem_acvp (NIST's files from code/lab/acvp, commit c719d09)"
  ACVP_DIR=$ACVP_DIR nice -n 19 cargo test --release -j 2 -p bedrock --test mlkem_acvp 2>&1 |
    grep -E '^test |test result'
} >"$RAW/$CH-acvp.txt"
{ header "cargo run --release --example ch15_speed"
  nice -n 19 cargo run -q --release -j 2 -p pouch --example ch15_speed; } >"$RAW/$CH-speed.txt"
M=$SCRATCH/mac
rm -rf "$M"; mkdir -p "$M"
export POUCH_SEED=$FIXED_SEED POUCH_NOW=$FIXED_NOW
"$BIN/pouch" genkey ira >"$M/ira.key"; "$BIN/pouch" genkey raghav >"$M/raghav.key"
IP=$("$BIN/pouch" pubkey <"$M/ira.key"); RP=$("$BIN/pouch" pubkey <"$M/raghav.key")
"$BIN/pouch" pq-psk --answer --on "127.0.0.1:$PORT_I" --peer "127.0.0.1:$PORT_R" --key "$M/ira.key" \
  --peer-key "$RP" --rounds 2 >"$M/ira.txt" 2>&1 &
IPID=$!
trap 'kill $IPID 2>/dev/null || true' EXIT INT TERM
sleep 0.3
{ header "README step 2: pouch pq-psk on loopback, ports $PORT_I and $PORT_R, a round every 5 s (keys printed only)"
  echo "--- Raghav's side (second terminal)"
  "$BIN/pouch" pq-psk --offer --on "127.0.0.1:$PORT_R" --peer "127.0.0.1:$PORT_I" --key "$M/raghav.key" \
    --peer-key "$IP" --every 5 --rounds 2
  wait $IPID || true
  echo "--- Ira's side (first terminal)"
  cat "$M/ira.txt"
} >"$RAW/$CH-mac-round.txt" 2>&1

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), wireguard-tools $(dpkg-query -W -f "\${Version}" wireguard-tools), $(tcpdump --version 2>&1 | head -1)"')
if [ -z "${REUSE_VM:-}" ]; then
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch15-post-quantum/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
    { cat "$SCRATCH/vm.log" >&2; exit 1; }
  grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  rm -rf "$SCRATCH/vm"
  "$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
fi
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILE
  { header "$2" vm; cat "$V/$3"; } | sed -e 's#/home/[^ ]*/code/#code/#g' -e 's#/tmp/pouch-ch15/c15[ab]*/##g' \
    >"$RAW/$CH-$1.txt"
}
S="pouch-lab\$ sudo sh ch15-post-quantum/netns.sh"
for m in plain pq quick-typed quick-hash; do keep "record-$m" "$S record $m" "record-$m.txt"; done
keep kernel-ira "$S kernel-ira" kernel-ira.txt
keep kernel-raghav "$S kernel-raghav" kernel-raghav.txt

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q 'both_sides_put_the_same_key_in_the_slot ... ok' "$RAW/$CH-test.txt"
grep -q 'keygen_matches_every_test ... ok' "$RAW/$CH-acvp.txt"
grep -q 'encap_decap_matches_every_test ... ok' "$RAW/$CH-acvp.txt"
[ "$(grep -c "round [12]'s key, fingerprint" "$RAW/$CH-mac-round.txt")" = 4 ]
grep -q 'pouch 0.15.0' "$V/version.txt"
R=$RAW/$CH-record
grep -q 'proof v7: gold on ivory' "$R-plain.txt"
grep -q 'opened 0 of' "$R-quick-typed.txt"
grep -q 'with the leaked key in the slot, his letter 2 matches' "$R-quick-typed.txt"
grep -q 'stay sealed' "$R-pq.txt"
! grep -q '"Revati.s card, proof v7' "$R-pq.txt"
grep -q 'the slot held something else' "$R-pq.txt"
grep -q 'a post-quantum lockbox, round 1' "$R-pq.txt"
grep -q 'the quick fix.s starting key' "$R-quick-hash.txt"
grep -q 'Invoice 118' "$R-quick-hash.txt"
K=$RAW/$CH-kernel
grep -q 'preshared key: (hidden)' "$K-ira.txt"
grep -q 'preshared key: (hidden)' "$K-raghav.txt"
grep -q 'wg set wg0 peer 2XfeuJDo... preshared-key /dev/stdin: round 3' "$K-ira.txt"
grep -q 'wg set wg0 peer CkrMVJkr... preshared-key /dev/stdin: round 2' "$K-raghav.txt"
grep -q '250 packets transmitted, 24[5-9] received\|250 packets transmitted, 250 received' "$K-ira.txt"
grep -q '250 packets transmitted, 24[5-9] received\|250 packets transmitted, 250 received' "$K-raghav.txt"
grep -q 'the keys are 120.[0-9]* s old' "$K-raghav.txt"
grep -q '100% packet loss' "$K-ira.txt"
grep -q 'Invalid handshake response from 192.0.2.2:51820' "$K-ira.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
