#!/bin/sh
# Chapter 16, "What goes wrong, and the close": reruns every output the
# chapter quotes, into results/raw/ch16-*.txt.
#   sh code/ch16-what-goes-wrong/run.sh
# The Mac part: byhand.py, the study's tests and every pouch test, Manav's
# fuzzer (16 million inputs, about 25 s) and the line count. No sudo.
# The lab VM part (vm.sh, through linux-box.sh run, about 2 minutes plus
# the build): TunnelVision with pouch and with the kernel's WireGuard, the
# kill switch and the namespace.
# REUSE_VM=1 checks the copy of vm.sh's last output again.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch16
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch16-run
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

# --- by hand; the tests; the fuzzer; the count ---
{ header "python3 code/ch16-what-goes-wrong/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p pouch --test ch16_study"
  nice -n 19 cargo test --release -j 2 -p pouch --test ch16_study 2>&1 |
    grep -E '^test [a-z0-9_]+ |test result'
} >"$RAW/$CH-study.txt"
{ header "cargo test --release -p pouch (every test pouch has, chapters 1 to 16)"
  nice -n 19 cargo test --release -j 2 -p pouch >"$SCRATCH/tests.log" 2>&1 || true
  grep -E '^test result|Running|Doc-tests' "$SCRATCH/tests.log" | sed -e 's# (.*)$##' -e 's/ *$//'
  grep '^test result' "$SCRATCH/tests.log" |
    awk '{ p += $4; f += $6 } END { printf "all: %d passed, %d failed\n", p, f }'
} >"$RAW/$CH-tests.txt"
{ header "cargo run --release --example ch16_fuzz -- 1000000"
  nice -n 19 "$BIN/examples/ch16_fuzz" 1000000; } >"$RAW/$CH-fuzz.txt"
{ header "wc -l src/*.rs (from code/pouch); and without blank lines and // comments"
  (cd pouch && wc -l src/*.rs)
  for d in src examples tests; do
    printf '%s: %s lines with code (not blank, not starting //)\n' "$d" \
      "$(cat pouch/$d/*.rs | grep -v -E '^[[:space:]]*(//|$)' | wc -l | tr -d ' ')"
  done
  printf 'src without x25519.rs (copied): %s lines with code\n' \
    "$(ls pouch/src/*.rs | grep -v x25519 | xargs cat | grep -v -E '^[[:space:]]*(//|$)' | wc -l | tr -d ' ')"
} >"$RAW/$CH-lines.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), wireguard-tools $(dpkg-query -W -f "\${Version}" wireguard-tools), dhcpcd $(dhcpcd --version | head -1 | cut -d" " -f2), $(busybox | head -1 | cut -d" " -f1-2), $(nft --version | cut -d" " -f1-2), $(tcpdump --version 2>&1 | head -1)"')
if [ -z "${REUSE_VM:-}" ]; then
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "ONLY='leak killswitch netns' sh code/ch16-what-goes-wrong/vm.sh $VMOUT" \
    >"$SCRATCH/vm.log" 2>&1 || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  rm -rf "$SCRATCH/vm"
  "$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
fi
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILE
  { header "$2" vm; cat "$V/$3"; } | sed -e 's#/home/[^ ]*/code/#code/#g' >"$RAW/$CH-$1.txt"
}
S="pouch-lab\$ sudo sh ch16-what-goes-wrong/netns.sh"
keep leak-ekta "$S leak ekta" leak-ekta.txt
keep leak-rogue "$S leak rogue" leak-rogue.txt
keep leak-wg-quick "$S leak-wg-quick" leak-wg-quick.txt
keep killswitch "$S killswitch" killswitch.txt
keep netns "$S netns" netns.txt

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q '^1.0.0$\|pouch 1.0.0' "$V/version.txt"
grep -q 'test result: ok. 9 passed' "$RAW/$CH-study.txt"
grep -q 'all: [0-9]* passed, 0 failed' "$RAW/$CH-tests.txt"
grep -q 'Manav.s fuzzer: 16000000 inputs, 0 panics' "$RAW/$CH-fuzz.txt"
grep -q 'letter 1 (148 bytes) .* accepted, 0 panics' "$RAW/$CH-fuzz.txt"
grep -q 'accepted with changes only in bytes 132-147' "$RAW/$CH-fuzz.txt"
grep -q 'accepted with changes only in bytes 4-7, 116-147' "$RAW/$CH-fuzz.txt"
R=$RAW/$CH
grep -q 'lines naming 198.51.100.80: 0' "$R-leak-ekta.txt"
grep -q 'the website got from 10.9.0.1' "$R-leak-ekta.txt"
grep -q 'adding host route to 198.51.100.80 via 192.0.2.3' "$R-leak-rogue.txt"
grep -q 'option 121, 14 bytes: 20 c6 33 64 50 c0 00 02 03 00 c0 00 02 fe' "$R-leak-rogue.txt"
grep -q '198.51.100.80 via 192.0.2.3 dev s-ira' "$R-leak-rogue.txt"
grep -q 'lines naming 198.51.100.80: 7' "$R-leak-rogue.txt"
grep -q "in the clear: Revati's card, proof v8" "$R-leak-rogue.txt"
grep -q 'the website got from 192.0.2.1' "$R-leak-rogue.txt"
grep -q 'lines naming 198.51.100.80: 7' "$R-leak-wg-quick.txt"
grep -q 'suppress_prefixlength 0' "$R-leak-wg-quick.txt"
grep -q '3 packets transmitted, 0 received, 100% packet loss' "$R-killswitch.txt"
grep -q 'counter packets 4 bytes 324 drop' "$R-killswitch.txt"
grep -q 'lines naming 198.51.100.80: 0' "$R-killswitch.txt"
grep -q '198.51.100.80 dev pouch0' "$R-netns.txt"
grep -q 'lines naming 198.51.100.80: 0' "$R-netns.txt"
grep -q 'the website got from 10.9.0.1' "$R-netns.txt"
for f in leak-ekta leak-rogue leak-wg-quick killswitch netns; do
  grep -q '3 packets transmitted, 3 received' "$R-$f.txt"
done
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
