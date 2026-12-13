#!/bin/sh
# Chapter 9's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator
# (namespaces, TUN devices, the kernel's WireGuard, wg-quick, tcpdump,
# the kernel log, apt). run.sh calls it through linux-box.sh run; it
# writes one file per run into OUT. About 6 minutes.
#   sh code/ch09-roaming/vm.sh OUT
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch --bins --examples
NET="$(pwd)/ch09-roaming/netns.sh"
N() { sudo env LOGS=/tmp/pouch-ch09 sh "$NET" "$@"; }
cleanup() { N down 2>/dev/null || true; }
trap cleanup EXIT INT TERM
cleanup
ONLY=${ONLY:-}
want() { [ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "; }
if want roam; then
  N roam >"$OUT/roam.txt" 2>&1
  N roam kernel >"$OUT/roam-kernel.txt" 2>&1
  N roam wggo >"$OUT/roam-wggo.txt" 2>&1
fi
if want hijack; then
  N hijack >"$OUT/hijack.txt" 2>&1
  N hijack --quick-fix-roam-any >"$OUT/hijack-quick-fix.txt" 2>&1
  N hijack-kernel >"$OUT/hijack-kernel.txt" 2>&1
fi
if want routing; then
  N routing >"$OUT/routing.txt" 2>&1
  N routing quick-fix >"$OUT/routing-quick-fix.txt" 2>&1
  sleep 6   # the kernel writes at most ten debug lines in five seconds
  N routing-kernel >"$OUT/routing-kernel.txt" 2>&1
fi
if want full; then
  N loop >"$OUT/loop.txt" 2>&1
  N full >"$OUT/full.txt" 2>&1
  N full-wg-quick >"$OUT/full-wg-quick.txt" 2>&1
  N dns-leak >"$OUT/dns-leak.txt" 2>&1
fi
if want mtu; then N mtu >"$OUT/mtu.txt" 2>&1; fi
if want config; then N config >"$OUT/config.txt" 2>&1; fi
if want qr; then
  # the phone's config as a QR code (README step 9): LAB DEMO KEY
  command -v qrencode >/dev/null 2>&1 || sudo apt-get install -y -q qrencode >/dev/null
  qrencode --version 2>&1 | head -n 1 >"$OUT/qr-version.txt"
  qrencode -t SVG -o "$OUT/phone-qr.svg" <ch09-roaming/phone.conf
  qrencode -t ASCII -m 2 <ch09-roaming/phone.conf >"$OUT/phone-qr.txt"
fi
if want bulk; then N bulk >"$OUT/bulk.txt" 2>&1; fi
sudo chown -R "$(id -u)" "$OUT"
echo "vm.sh: done"
