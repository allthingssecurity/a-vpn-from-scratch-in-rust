#!/bin/sh
# Chapter 10's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator
# (namespaces, TUN devices, the kernel's WireGuard, perf). run.sh calls it
# through linux-box.sh run; it writes one file per run into OUT. About 20
# minutes, most of it iperf3. BEFORE_SRC is a copy of the code at tag
# ch09 (run.sh makes it); chapter 9's pouch is built from it.
#   sh code/ch10-fast/vm.sh OUT [BEFORE_SRC]
set -e
OUT=$1 BEFORE_SRC=${2:-}
[ -n "$BEFORE_SRC" ] && BEFORE_SRC=$(cd "$BEFORE_SRC" && pwd)
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins --examples
if [ -n "$BEFORE_SRC" ]; then
  (cd "$BEFORE_SRC" && CARGO_TARGET_DIR=/tmp/pouch-ch10-before nice -n 19 cargo build -q --release -j 2 -p pouch --bins)
  cp /tmp/pouch-ch10-before/release/pouch /tmp/pouch-0.9
fi
/tmp/pouch-0.9 --version >"$OUT/before-version.txt"
./target/release/pouch --version >>"$OUT/before-version.txt"
NET="$(pwd)/ch10-fast/netns.sh"
R() { sudo env LOGS=/tmp/pouch-ch10 FLAGS="${FLAGS:-}" sh "$NET" "$@"; }
cleanup() { R down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
cleanup
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want speed; then
  nice -n 5 ./target/release/examples/ch10_speed >"$OUT/speed-vm.txt"
fi
if want table; then R table 5 >"$OUT/table.txt" 2>&1; fi
if want steps; then R steps 3 >"$OUT/steps.txt" 2>&1; fi
if want profile; then
  R profile before >"$OUT/profile-before.txt" 2>&1
  R profile pouch >"$OUT/profile-after.txt" 2>&1
fi
if want ping; then R ping-load >"$OUT/ping-load.txt" 2>&1; fi
if want mix; then R mix >"$OUT/mix.txt" 2>&1; fi
if want manav; then FLAGS="--workers 2" R manav >"$OUT/manav.txt" 2>&1; fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
