#!/bin/sh
# Chapter 9's Mac steps that need the administrator (sections 9.6 and 9.9).
# Written for the author to run; the book quotes no output from it until
# it has been run. From the `code` folder:
#   sudo sh ch09-roaming/mac-sudo.sh full     # all traffic into the tunnel, the Mac's way
#   sudo sh ch09-roaming/mac-sudo.sh phone    # pouch waits for a phone on this Mac's Wi-Fi
# Why sudo: opening a utun and changing the Mac's rule book (route) are
# the steps macOS keeps for the administrator. The build and limactl run
# as you, never as root.
# full:
#   1. builds pouch (release, niced, 2 jobs), as you;
#   2. the VM half (pouch-lab, started if stopped): Raghav's pouch from
#      raghav.conf on the VM's address, port 7701, card 10.9.0.2/24;
#   3. the Mac half: Ira's pouch from ira-full.conf (without FwMark, which
#      is Linux's, without DNS, and with the VM as Endpoint) on a utun,
#      then the three routes wg-quick makes on macOS for 0.0.0.0/0:
#        route -q -n add -inet 0.0.0.0/1 -interface utunN
#        route -q -n add -inet 128.0.0.0/1 -interface utunN
#        route -q -n add -inet VM_IP -interface EPIF   (the endpoint route)
#      (EPIF: the interface the Mac reached the VM by before; wg-quick
#      uses the Wi-Fi's router, which is right for an endpoint out on
#      the internet but would send the VM's letters to the router)
#      then `route -n get` for 198.51.100.80 and for the VM, and three
#      pings to 10.9.0.2. For about 10 s the Mac's other traffic goes into
#      the tunnel and no further (the VM does not forward it);
#   4. deletes the three routes, stops both pouches, writes
#      results/raw/ch09-mac-sudo-full.txt (no home folder, user or machine
#      names), and stops the VM again if it started it.
# phone:
#   pouch from raghav.conf on this Mac's Wi-Fi address, port 51820, as
#   Raghav's box, for 300 s, with the card 10.9.0.2 (and a route to
#   10.9.0.0/24); it writes lab/out/ch09/mac-sudo/phone.conf (phone.conf
#   with this Mac's address as Endpoint: LAB DEMO KEYS) for you to turn
#   into a QR code (`qrencode -t ansiutf8 < phone.conf`, in the lab VM)
#   and scan with the official app. The Mac's firewall must let UDP 51820
#   in. Success: the app shows a recent handshake and received bytes, and
#   pouch's log says "Ira's phone's endpoint moves ... (letter 1 opened".
# It never touches any Lima instance but pouch-lab (linux-box.sh refuses
# `vmm`), and every wait has a limit.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
CH=ch09
MODE=${1:-}
case $MODE in full | phone) ;; *) echo "usage: sudo sh ch09-roaming/mac-sudo.sh full|phone" >&2; exit 1 ;; esac
[ "$(uname -s)" = Darwin ] || { echo "mac-sudo.sh: this is the Mac's half (macOS only)" >&2; exit 1; }
if [ "$(id -u)" != 0 ]; then
  echo "mac-sudo.sh: run it with sudo, from the code folder: sudo sh ch09-roaming/mac-sudo.sh $MODE" >&2
  exit 1
fi
U=${SUDO_USER:-}
if [ -z "$U" ] || [ "$U" = root ]; then
  echo "mac-sudo.sh: start it from your own account with sudo (it builds and runs limactl as you)" >&2
  exit 1
fi
UHOME=$(dscl . -read "/Users/$U" NFSHomeDirectory | awk '{ print $2 }')
UPATH="$UHOME/.cargo/bin:$(sudo -u "$U" -i printenv PATH 2>/dev/null || true):$PATH"
as_user() { sudo -u "$U" -H env PATH="$UPATH" "$@"; }
LIMACTL=${LIMACTL:-$(as_user sh -c 'command -v limactl' || true)}
export LIMACTL
. "$HERE/../lab/env.sh"
RAW=$RESULTS/raw
S=$OUT/$CH/mac-sudo
VMOUT=/tmp/pouch-ch09-mac
as_user mkdir -p "$S" "$RAW"
cd "$CODE"
L() { as_user nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }

# limit SECS CMD...: run CMD, stop it if it takes longer than SECS.
limit() {
  _secs=$1; shift
  "$@" &
  _p=$!
  ( sleep "$_secs"; kill "$_p" 2>/dev/null ) >/dev/null 2>&1 &
  _w=$!
  _st=0
  wait "$_p" || _st=$?
  kill "$_w" 2>/dev/null || true
  return "$_st"
}
# utun_of FILE: wait (at most 10 s) for pouch's first line, print utunN.
utun_of() {
  for _ in $(seq 1 100); do
    _n=$(grep -Eo 'utun[0-9]+' "$1" 2>/dev/null | head -n 1 || true)
    [ -n "$_n" ] && { echo "$_n"; return 0; }
    sleep 0.1
  done
  echo "mac-sudo.sh: pouch printed no utun name:" >&2
  cat "$1" >&2
  return 1
}


PID=
VM_IP=
STARTED_VM=
VMJOB=
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
  route -q -n delete -inet 0.0.0.0/1 >/dev/null 2>&1 || true
  route -q -n delete -inet 128.0.0.0/1 >/dev/null 2>&1 || true
  [ -n "$VM_IP" ] && route -q -n delete -inet "$VM_IP" >/dev/null 2>&1 || true
  if [ -n "$VMJOB" ]; then
    limit 20 L sh -c 'sudo pkill -f "release/pouch up"; sudo ip link del pouch0' >/dev/null 2>&1 || true
    kill "$VMJOB" 2>/dev/null || true
  fi
  [ -n "$STARTED_VM" ] && as_user sh "$CODE/lab/linux-box.sh" stop >/dev/null 2>&1 || true
  chown -R "$U" "$S" 2>/dev/null || true
  [ -e "$RAW/$CH-mac-sudo-full.txt" ] && chown "$U" "$RAW/$CH-mac-sudo-full.txt"
  return 0
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

echo "mac-sudo.sh: building pouch (as you, not root)"
limit 900 as_user nice -n 19 cargo build -q --release -j 2 -p pouch
POUCH="${CARGO_TARGET_DIR:-$CODE/target}/release/pouch"
[ -x "$POUCH" ] || { echo "mac-sudo.sh: no $POUCH" >&2; exit 1; }

if [ "$MODE" = phone ]; then
  IF=$(route -n get default | awk '/interface:/ { print $2 }')
  MY_IP=$(ipconfig getifaddr "$IF")
  [ -n "$MY_IP" ] || { echo "mac-sudo.sh: no address on $IF" >&2; exit 1; }
  sed "s/^Endpoint = .*/Endpoint = $MY_IP:51820/" "$HERE/phone.conf" >"$S/phone.conf"
  echo "mac-sudo.sh: lab/out/ch09/mac-sudo/phone.conf: make a QR code of it and scan it with the official app"
  echo "mac-sudo.sh: pouch up --config ch09-roaming/raghav.conf --on $MY_IP:51820 (300 s)"
  "$POUCH" up --config "$HERE/raghav.conf" --on "$MY_IP:51820" --for 300 >"$S/phone-pouch.txt" 2>&1 &
  PID=$!
  DEV=$(utun_of "$S/phone-pouch.txt")
  ifconfig "$DEV" inet 10.9.0.2 10.9.0.4 mtu 1420 up
  route -q -n add -inet 10.9.0.0/24 -interface "$DEV" >/dev/null 2>&1 || true
  tail -f "$S/phone-pouch.txt" &
  TAIL=$!
  wait "$PID" || true
  PID=
  kill "$TAIL" 2>/dev/null || true
  exit 0
fi

# --- full: the VM half ---
as_user "$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "mac-sudo.sh: no lab VM $BOX (Before you start makes it)" >&2; exit 1; }
if ! as_user "$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running; then
  STARTED_VM=1
  limit 300 as_user sh "$CODE/lab/linux-box.sh" start >/dev/null 2>&1
fi
VM_IP=$(L ip -4 -o address show lima0 | awk '{ split($4, a, "/"); print a[1] }')
MAC_IP=$(L ip -4 route show dev lima0 default | awk '{ print $3 }')
[ -n "$MAC_IP" ] || MAC_IP=${VM_IP%.*}.1
[ -n "$VM_IP" ] || { echo "mac-sudo.sh: the VM has no lima0 address" >&2; exit 1; }
cat >"$S/vm-half.sh" <<'VMHALF'
#!/bin/sh
# Written by mac-sudo.sh: Raghav's pouch for the Mac's all-traffic test.
set -e
OUT=$1 VM_IP=$2
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd code
nice -n 19 cargo build -q --release -j 2 -p pouch
P=$(pwd)/target/release/pouch
sudo ip link del pouch0 2>/dev/null || true
sudo "$P" up --config ch09-roaming/raghav.conf --on "$VM_IP:7701" --name pouch0 --for 120 >"$OUT/raghav.txt" 2>&1 &
for _ in $(seq 1 50); do ip link show pouch0 >/dev/null 2>&1 && break; sleep 0.1; done
sudo ip addr add 10.9.0.2/24 dev pouch0
sudo ip link set pouch0 mtu 1420 up
touch "$OUT/ready"
wait
VMHALF
chown "$U" "$S/vm-half.sh"
as_user sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/lab/out/$CH/mac-sudo/vm-half.sh $VMOUT $VM_IP" >"$S/vm.log" 2>&1 &
VMJOB=$!
for _ in $(seq 1 600); do
  limit 10 L test -f "$VMOUT/ready" 2>/dev/null && break
  kill -0 "$VMJOB" 2>/dev/null || { cat "$S/vm.log" >&2; exit 1; }
  sleep 1
done

# --- full: the Mac half ---
grep -v -e '^FwMark' -e '^DNS' "$HERE/ira-full.conf" |
  sed "s/^Endpoint = .*/Endpoint = $VM_IP:7701/" >"$S/ira-mac.conf"
GATEWAY=$(route -n get default | awk '/gateway:/ { print $2 }')
EPIF=$(route -n get "$VM_IP" | awk '/interface:/ { print $2 }')
"$POUCH" up --config "$S/ira-mac.conf" --on "$MAC_IP:7700" --for 30 >"$S/ira.txt" 2>&1 &
PID=$!
DEV=$(utun_of "$S/ira.txt")
{
  echo "# sudo sh ch09-roaming/mac-sudo.sh full"
  echo "# the Mac: macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string), $("$POUCH" --version), $(date -u +%Y-%m-%d), as root through sudo"
  echo "mac# ifconfig $DEV inet 10.9.0.1 10.9.0.2 mtu 1420 up"
  ifconfig "$DEV" inet 10.9.0.1 10.9.0.2 mtu 1420 up
  route -q -n add -inet 10.9.0.0/24 -interface "$DEV" >/dev/null 2>&1 || true
  echo "mac# route -q -n add -inet 0.0.0.0/1 -interface $DEV"
  route -q -n add -inet 0.0.0.0/1 -interface "$DEV"
  echo "mac# route -q -n add -inet 128.0.0.0/1 -interface $DEV"
  route -q -n add -inet 128.0.0.0/1 -interface "$DEV"
  echo "mac# route -q -n add -inet VM_IP -interface $EPIF   (the endpoint route, the way to the VM before)"
  route -q -n add -inet "$VM_IP" -interface "$EPIF" || true
  echo "mac# route -n get 198.51.100.80"
  route -n get 198.51.100.80 | grep -E 'route to|interface'
  echo "mac# route -n get VM_IP"
  route -n get "$VM_IP" | grep -E 'interface'
  echo "mac# ping -c 3 10.9.0.2"
  ping -c 3 -t 10 10.9.0.2 2>&1 | tail -n 2 | head -n 1
} 2>&1 | sed -e "s/$VM_IP/VM_IP/g" -e "s/$GATEWAY/GATEWAY/g" -e "s/$MAC_IP/MAC_IP/g" >"$S/full.txt"
kill "$PID" 2>/dev/null || true
PID=
grep -E 'letter 1|letter 2|tally' "$S/ira.txt" | sed -e "s/$VM_IP/VM_IP/g" -e "s/$MAC_IP/MAC_IP/g" >>"$S/full.txt" || true
if grep -q -e "$UHOME" -e "$U" "$S/full.txt"; then echo "mac-sudo.sh: the output names you; not saved" >&2; exit 1; fi
cp "$S/full.txt" "$RAW/$CH-mac-sudo-full.txt"
cat "$S/full.txt"
