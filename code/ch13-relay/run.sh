#!/bin/sh
# Chapter 13, "Tanvi's relay": reruns every output the chapter quotes,
# into results/raw/ch13-*.txt.
#   sh code/ch13-relay/run.sh
# The Mac part: byhand.py, the tests (the frames, the key check, the
# retry), and Tanvi's relay on loopback refusing Manav's claim (port
# 7704, env.sh's relay port).
# The lab VM part (vm.sh, through linux-box.sh run, about 5 minutes):
# the tunnel through the relay past a strict gate, with UDP blocked, the
# move back to direct, direct against relayed, TCP inside TCP on a lossy
# line, Manav's claim with and without the key check, and the kernel on
# the direct path. No sudo on the Mac.
# REUSE_VM=1 checks the copy of vm.sh's last output again.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch13
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch13-run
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

# --- by hand, then by python3; the tests; the relay on loopback ---
{ header "python3 code/ch13-relay/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p pouch --lib -- relay"
  nice -n 19 cargo test --release -j 2 -p pouch --lib -- relay 2>&1 |
    grep -E '^test [a-z0-9_]+::|test result: ok. [1-9]'
} >"$RAW/$CH-test.txt"
RELAY_PUB=cftJolhKq83gqmb872Oczjt1Ed9ewzi7ibrbd5uLNTQ=
RAGHAV_PUB=2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
POUCH_SEED=$FIXED_SEED "$BIN/pouch" relay-server --on "127.0.0.1:$PORT_RELAY" --key ch13-relay/tanvi.key \
  >"$SCRATCH/mac-relay.txt" 2>&1 &
RP=$!
trap 'kill $RP 2>/dev/null || true' EXIT INT TERM
sleep 0.5
{ header "cargo run -q --release -- relay-claim --relay 127.0.0.1:$PORT_RELAY --relay-key $RELAY_PUB --claim $RAGHAV_PUB --for 2"
  POUCH_SEED=$FIXED_SEED "$BIN/pouch" relay-claim --relay "127.0.0.1:$PORT_RELAY" --relay-key "$RELAY_PUB" \
    --claim "$RAGHAV_PUB" --for 2
  sleep 0.3
  echo "--- Tanvi's relay, in the other terminal"
  cat "$SCRATCH/mac-relay.txt"
} >"$RAW/$CH-mac-claim.txt" 2>&1
kill $RP 2>/dev/null || true

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(nft --version | cut -d" " -f1-2), $(iperf3 --version | head -n 1 | cut -d" " -f1-2), wireguard-tools $(dpkg-query -W -f "\${Version}" wireguard-tools)"')
if [ -z "${REUSE_VM:-}" ]; then
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch13-relay/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
    { cat "$SCRATCH/vm.log" >&2; exit 1; }
  grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  rm -rf "$SCRATCH/vm"
  "$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
fi
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILE
  { header "$2" vm; cat "$V/$3"; } | sed -e 's#/home/[^ ]*/ch1[23]-[a-z-]*/#ch13-relay/#g' >"$RAW/$CH-$1.txt"
}
S="pouch-lab\$ sudo sh ch13-relay/netns.sh"
keep relay "$S relay" relay.txt
keep noudp "$S noudp" noudp.txt
keep upgrade "$S upgrade" upgrade.txt
keep measure "$S measure 3" measure.txt
keep meltdown "$S meltdown 2" meltdown.txt
keep manav "$S manav" manav.txt
keep manav-no-check "$S manav no-check" manav-no-check.txt
keep kernel "pouch-lab\$ sudo sh ch12-hole-punching/netns.sh kernel-pouch-starts (pouch 0.13.0)" kernel.txt

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q 'relay_proof_fits_only_with_the_private_key ... ok' "$RAW/$CH-test.txt"
grep -q 'frames_that_run_together_come_apart ... ok' "$RAW/$CH-test.txt"
grep -q "refused by the relay: 'the proof does not fit that key'" "$RAW/$CH-mac-claim.txt"
grep -q 'pouch 0.13.0' "$V/version.txt"
grep -q 'no knock got through: Raghav goes through Tanvi.s relay' "$RAW/$CH-relay.txt"
grep -q '3 packets transmitted, 2 received' "$RAW/$CH-relay.txt"
[ "$(grep -c 'sent:     42772a9988206ff1\|received: 42772a9988206ff1' "$RAW/$CH-relay.txt")" = 2 ]
grep -q 'Tanvi saw: 183 bytes from CkrMVJkr' "$RAW/$CH-relay.txt"
grep -q 'length 00 b5, type 6' "$RAW/$CH-relay.txt"
grep -q 'no direct way: no answer from 192.0.2.50:3478' "$RAW/$CH-noudp.txt"
grep -q '3 packets transmitted, 2 received' "$RAW/$CH-noudp.txt"
grep -q "Raghav's endpoint moves from relay:2XfeuJDo... to 198.51.100.7:51820" "$RAW/$CH-upgrade.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-upgrade.txt"
grep -q 'relayed, iperf3 -t 5, run 3' "$RAW/$CH-measure.txt"
grep -q 'relayed, 10 ms and 1% loss each way, iperf3 -t 10, run 2' "$RAW/$CH-meltdown.txt"
grep -q "refused 2XfeuJDo...: the proof does not fit that key" "$RAW/$CH-manav.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-manav.txt"
grep -q 'letters meant for 2XfeuJDo... came to him' "$RAW/$CH-manav-no-check.txt"
grep -q '3 packets transmitted, 0 received' "$RAW/$CH-manav-no-check.txt"
grep -q 'latest handshake' "$RAW/$CH-kernel.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-kernel.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
