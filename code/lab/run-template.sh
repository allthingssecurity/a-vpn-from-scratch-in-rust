#!/bin/sh
# The pattern every chapter's run.sh follows (WRITERS.md, "run.sh"). Copy it
# to code/chNN-slug/run.sh, set CH, and replace the runs in the middle with
# the chapter's own. Each run.sh:
#   - builds pouch (release, niced, 2 jobs) so the Mac stays responsive;
#   - reruns byhand.py --answers and every run the chapter quotes, with the
#     fixed seed, each into results/raw/chNN-NAME.txt under a two-line header
#     (the command as the chapter writes it; the machine, Rust and the date);
#   - runs the VM's part through linux-box.sh run (the kernel referee,
#     namespaces), never with sudo on the Mac;
#   - checks the referee's verdict in those files (grep -q), so a run.sh that
#     finishes means the chapter's numbers still hold;
#   - leaves nothing listening on 7700-7709, even when it fails.
# As written here it is a smoke test of the Mac side of the lab:
#   sh code/lab/run-template.sh          (writes results/raw/ch00-*.txt)
#   RESULTS=/some/scratch sh code/lab/run-template.sh
#
# Adapted from the PQ book's code/lab/run-template.sh (commit 1d0ccf0).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=${CH:-ch00}
RAW=$RESULTS/raw
mkdir -p "$RAW" "$OUT/$CH"
cd "$CODE"

# Wait until the party ports are free, and leave nothing listening, even on
# failure. (UDP has no LISTEN state: lsof -iUDP shows bound sockets.)
busy() { lsof -nP -iTCP:"$PORT_FIRST-$PORT_LAST" -sTCP:LISTEN >/dev/null 2>&1 ||
  lsof -nP -iUDP:"$PORT_FIRST-$PORT_LAST" >/dev/null 2>&1; }
cleanup() { pkill -f 'target/release/pouch ' 2>/dev/null || true; }
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: a port in $PORT_FIRST-$PORT_LAST is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2
POUCH="$CODE/target/release/pouch"
header() {
  echo "# $1"
  if command -v sw_vers >/dev/null; then
    OS="macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string)"
  else
    OS="$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
  fi
  echo "# $OS, $(rustc --version), $(date -u +%Y-%m-%d)"
}

# --- the chapter's runs (replace these) ---
{ header "cargo run -q --release -- --version"; "$POUCH" --version; } \
  >"$RAW/$CH-version.txt"
# A chapter's byhand.py prints its answers only with --answers:
# { header "python3 code/chNN-slug/byhand.py --answers ($(python3 --version))"
#   python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
# A chapter's VM part (the kernel referee in namespaces), copied to the VM:
# sh "$CODE/lab/linux-box.sh" run "$BOOK" "sudo sh code/chNN-slug/vm.sh" \
#   >"$RAW/$CH-vm.txt"

# --- the checks: the numbers the chapter quotes are still there ---
grep -q '^pouch ' "$RAW/$CH-version.txt"
# No home folder in a results file.
if grep -l "$HOME" "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names the home folder" >&2
  exit 1
fi
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
