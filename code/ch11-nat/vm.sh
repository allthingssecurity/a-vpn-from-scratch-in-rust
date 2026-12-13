#!/bin/sh
# Chapter 11's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM for namespaces and nftables. run.sh calls it
# through linux-box.sh run; it writes one file per run into OUT. About 4
# minutes, most of it the `lifetime` run watching two register lines age.
#   sh code/ch11-nat/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins
./target/release/pouch --version >"$OUT/version.txt"
# the referee client, Ubuntu's stun-client package (optional: skipped if
# apt cannot install it)
dpkg -s stun-client >/dev/null 2>&1 ||
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q stun-client >/dev/null 2>&1 || true
NET="$(pwd)/ch11-nat/netns.sh"
R() { sudo env LOGS=/tmp/pouch-ch11 sh "$NET" "$@"; }
cleanup() { R down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want register; then R register >"$OUT/register.txt" 2>&1; fi
if want first-letter; then R first-letter >"$OUT/first-letter.txt" 2>&1; fi
if want quick-fix; then R quick-fix >"$OUT/quick-fix.txt" 2>&1; fi
if want stun; then
  R stun >"$OUT/stun.txt" 2>&1
  R stun --strict >"$OUT/stun-strict.txt" 2>&1
fi
if want referee; then
  if command -v stun >/dev/null; then R referee >"$OUT/referee.txt" 2>&1
  else echo "stun-client is not installed: the referee run was skipped" >"$OUT/referee.txt"; fi
fi
if want wall; then R wall >"$OUT/wall.txt" 2>&1; fi
if want lifetime; then R lifetime >"$OUT/lifetime.txt" 2>&1; fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
