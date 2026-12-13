#!/bin/sh
# Chapter 14, "The family mesh": reruns every output the chapter quotes,
# into results/raw/ch14-*.txt.
#   sh code/ch14-mesh/run.sh
# The Mac part: byhand.py, the tests (the invitation, the sealed talk,
# the approval tags, the rules, the filter), and the coordination server
# on loopback (port 7705, env.sh's coordination port): the first
# invitation, an invitation used twice, Sudha's join and Raghav's
# approval, a key that does not match. No sudo on the Mac.
# The lab VM part (vm.sh, through linux-box.sh run, about 3 minutes): the
# whole family from invitations, who reaches whom, the rules, Sudha's
# photos, the kernel's WireGuard as a member, Ira moving; Manav's lying
# coordinator with and without the approval check.
# REUSE_VM=1 checks the copy of vm.sh's last output again.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch14
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch14-run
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

# --- by hand, then by python3; the tests; the register on loopback ---
{ header "python3 code/ch14-mesh/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test --release -p pouch --lib -- coord"
  nice -n 19 cargo test --release -j 2 -p pouch --lib -- coord 2>&1 |
    grep -E '^test [a-z0-9_]+::|test result: ok. [1-9]'
} >"$RAW/$CH-test.txt"
M=$SCRATCH/mac
rm -rf "$M"; mkdir -p "$M"
export POUCH_SEED=$FIXED_SEED POUCH_NOW=$FIXED_NOW
for n in tanvi-coord press-pc sudha-phone; do "$BIN/pouch" genkey "$n" >"$M/$n.key"; done
"$BIN/pouch" coord-server --on "127.0.0.1:$PORT_COORD" --key "$M/tanvi-coord.key" --rules ch14-mesh/rules.txt \
  --admin-invite press-pc,raghav,10.9.0.2 >"$M/server.txt" 2>&1 &
SP=$!
trap 'kill $SP 2>/dev/null || true' EXIT INT TERM
sleep 0.5
FIRST=$(sed -n 's/.*for the admin.s device press-pc: //p' "$M/server.txt")
J() { echo "\$ $*" | sed -e "s#$M/##g" -e "s#$BIN/#./target/release/#g"; "$@" 2>&1 | sed "s#$M/##g"; }
{ header "README step 2: the register on loopback, port $PORT_COORD (the commands as run, in order)"
  echo "--- Tanvi's server, in the first terminal"
  sed -n '1,2p' "$M/server.txt" | sed 's/^ *[0-9.]* s  //'
  echo "--- the press's PC, with the first invitation"
  J "$BIN/pouch" join "$FIRST" --key "$M/press-pc.key" --save "$M/press-pc.coord"
  echo "--- the same invitation, a second time"
  J "$BIN/pouch" join "$FIRST" --key "$M/sudha-phone.key" --save "$M/x.coord" || true
  echo "--- Raghav invites Sudha's phone"
  CODE14=$("$BIN/pouch" invite sudha-phone sudha --coord "$M/press-pc.coord" --key "$M/press-pc.key")
  echo "$CODE14 ($(printf %s "$CODE14" | wc -c | tr -d ' ') characters)"
  echo "--- Sudha's phone joins"
  J "$BIN/pouch" join "$CODE14" --key "$M/sudha-phone.key" --save "$M/sudha-phone.coord"
  echo "--- Raghav checks the key against a wrong one, then the one on her screen"
  J "$BIN/pouch" approve sudha-phone --coord "$M/press-pc.coord" --key "$M/press-pc.key" --expect Xq7Lm2Pd || true
  SHOWN=$("$BIN/pouch" pubkey <"$M/sudha-phone.key" | cut -c1-8)
  J "$BIN/pouch" approve sudha-phone --coord "$M/press-pc.coord" --key "$M/press-pc.key" --expect "$SHOWN"
  echo "--- the register as Tanvi's server holds it"
  "$BIN/pouch" members --coord "$M/press-pc.coord" --key "$M/press-pc.key"
  echo "--- Tanvi's server's log"
  sed 's/^ *[0-9.]* s  //' "$M/server.txt"
  echo "--- Sudha's file (sudha-phone.coord)"
  cat "$M/sudha-phone.coord"
} >"$RAW/$CH-mac-join.txt" 2>&1
kill $SP 2>/dev/null || true

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m), $(nft --version | cut -d" " -f1-2), wireguard-tools $(dpkg-query -W -f "\${Version}" wireguard-tools)"')
if [ -z "${REUSE_VM:-}" ]; then
  sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch14-mesh/vm.sh $VMOUT" >"$SCRATCH/vm.log" 2>&1 ||
    { cat "$SCRATCH/vm.log" >&2; exit 1; }
  grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  rm -rf "$SCRATCH/vm"
  "$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
fi
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILE
  { header "$2" vm; cat "$V/$3"; } | sed -e 's#/home/[^ ]*/ch14-mesh/#ch14-mesh/#g' -e 's#/tmp/pouch-ch14/##g' \
    >"$RAW/$CH-$1.txt"
}
S="pouch-lab\$ sudo sh ch14-mesh/netns.sh"
keep mesh "$S mesh" mesh.txt
keep manav "$S manav" manav.txt
keep manav-no-approval "$S manav no-approval" manav-no-approval.txt

# --- the checks: the verdicts the chapter quotes are still there ---
grep -q 'test result: ok' "$RAW/$CH-test.txt"
grep -q 'approval_fits_only_the_right_pair_of_keys ... ok' "$RAW/$CH-test.txt"
grep -q 'invitation_is_86_bytes_116_characters ... ok' "$RAW/$CH-test.txt"
grep -q 'I am the admin' "$RAW/$CH-mac-join.txt"
grep -q 'that invitation is unknown or already used' "$RAW/$CH-mac-join.txt"
grep -q 'my mesh address 10.9.0.1; my public key RoKq5QJB' "$RAW/$CH-mac-join.txt"
grep -q 'not approved' "$RAW/$CH-mac-join.txt"
grep -q 'approved sudha-phone; 2 approval tags made' "$RAW/$CH-mac-join.txt"
grep -q 'pouch 0.14.0' "$V/version.txt"
grep -q 'sudha-phone: my mesh address 10.9.0.5' "$RAW/$CH-mesh.txt"
grep -q 'approved raghav-laptop; 10 approval tags made' "$RAW/$CH-mesh.txt"
grep -q 'press-pc: sudha-phone: direct, IPv6' "$RAW/$CH-mesh.txt"
grep -q 'press-pc: revati-laptop: 15 knocks, none answered: relayed' "$RAW/$CH-mesh.txt"
grep -q 'ira-laptop: raghav-laptop: no way' "$RAW/$CH-mesh.txt"
grep -q 'ira-laptop     -> revati-laptop  4 of 4 back' "$RAW/$CH-mesh.txt"
grep -q 'raghav-laptop  -> press-pc       4 of 4 back' "$RAW/$CH-mesh.txt"
grep -q 'the rules let sudha-phone start only tcp/8081' "$RAW/$CH-mesh.txt"
[ "$(grep -c 'phone:  \([0-9a-f]*\)\.\.\.  folder: \1\.\.\.' "$RAW/$CH-mesh.txt")" = 3 ]
grep -q 'latest handshake' "$RAW/$CH-mesh.txt"
grep -q 'ira-laptop: I moved' "$RAW/$CH-mesh.txt"
grep -q 'ira-laptop: press-pc: direct, IPv6' "$RAW/$CH-mesh.txt"
grep -q 'no approval from the admin fits it: not added' "$RAW/$CH-manav.txt"
grep -q 'revati-tablet  -> ira-laptop     0 of 4 back' "$RAW/$CH-manav.txt"
grep -q 'quick fix: added with no approval check' "$RAW/$CH-manav-no-approval.txt"
grep -q 'revati-tablet  -> ira-laptop     4 of 4 back' "$RAW/$CH-manav-no-approval.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
