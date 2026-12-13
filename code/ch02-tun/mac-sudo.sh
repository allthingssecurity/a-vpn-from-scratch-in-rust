#!/bin/sh
# Chapter 2's two Mac steps that need the administrator (section 2.11), in
# one go, with no second terminal. Run it once, from the `code` folder:
#   sudo sh ch02-tun/mac-sudo.sh
# Why sudo: opening a utun is the step macOS keeps for the administrator,
# and giving it addresses changes the Mac's rule book. Everything else here
# runs as you (the build, limactl), never as root.
#   1. builds pouch (release, niced, 2 jobs), as you;
#   2. `pouch tun`: finds utunN in its first line, gives it 10.9.0.1 and
#      10.9.0.2, pings once (nobody answers: pouch only prints) and keeps
#      what pouch read, with the 4-byte family header;
#   3. the VM half (pouch-lab, started if it is stopped): Raghav's end on
#      192.168.64.2:7701 with pouch0 at 10.9.0.2/24, MTU 1472, and a
#      tcpdump on the VM's side of the cable;
#   4. `pouch tunnel` on the Mac to that end: ping -c 3 10.9.0.2 and
#      `route -n get 10.9.0.2`;
#   5. writes results/raw/ch02-mac-sudo-*.txt (no home folder, user or
#      machine names), then stops every pouch, removes the routes, and
#      stops the VM again if it started it.
# It never touches any Lima instance but pouch-lab (linux-box.sh refuses
# `vmm`), and every wait has a limit.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
CH=ch02

[ "$(uname -s)" = Darwin ] || { echo "mac-sudo.sh: this is the Mac's half (macOS only)" >&2; exit 1; }
if [ "$(id -u)" != 0 ]; then
  echo "mac-sudo.sh: run it with sudo, from the code folder: sudo sh ch02-tun/mac-sudo.sh" >&2
  exit 1
fi
U=${SUDO_USER:-}
if [ -z "$U" ] || [ "$U" = root ]; then
  echo "mac-sudo.sh: start it from your own account with sudo (it builds and runs limactl as you)" >&2
  exit 1
fi
UHOME=$(dscl . -read "/Users/$U" NFSHomeDirectory | awk '{ print $2 }')
# Your own PATH (rustup's cargo, Homebrew's limactl), not root's.
UPATH="$UHOME/.cargo/bin:$(sudo -u "$U" -i printenv PATH 2>/dev/null || true):$PATH"
as_user() { sudo -u "$U" -H env PATH="$UPATH" "$@"; }
LIMACTL=${LIMACTL:-$(as_user sh -c 'command -v limactl' || true)}
[ -n "$LIMACTL" ] || { echo "mac-sudo.sh: limactl not found in your PATH" >&2; exit 1; }
export LIMACTL
. "$HERE/../lab/env.sh"
RAW=$RESULTS/raw
S=$OUT/$CH/mac-sudo
VMOUT=/tmp/pouch-ch02-mac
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

TUNPID=
STARTED_VM=
VMJOB=
cleanup() {
  [ -n "$TUNPID" ] && kill "$TUNPID" 2>/dev/null || true
  pkill -f 'release/pouch (tun|tunnel)' 2>/dev/null || true
  # A utun's routes go with it; delete them anyway, in case one stayed.
  route -n delete -host 10.9.0.2 >/dev/null 2>&1 || true
  route -n delete -net 10.9.0.0/24 >/dev/null 2>&1 || true
  if [ -n "$VMJOB" ]; then
    limit 20 L sh -c 'sudo pkill -f "release/pouch"; sudo pkill tcpdump; sudo ip link del pouch0' \
      >/dev/null 2>&1 || true
    kill "$VMJOB" 2>/dev/null || true
  fi
  if [ -n "$STARTED_VM" ]; then
    as_user sh "$CODE/lab/linux-box.sh" stop >/dev/null 2>&1 || true
  fi
  chown -R "$U" "$S" 2>/dev/null || true
  for f in "$RAW/$CH"-mac-sudo-*.txt; do [ -e "$f" ] && chown "$U" "$f"; done
  return 0
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

busy() { lsof -nP -iUDP:"$PORT_FIRST-$PORT_LAST" >/dev/null 2>&1; }
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "mac-sudo.sh: a port in $PORT_FIRST-$PORT_LAST is busy" >&2; exit 1; fi

# --- 1. build, as you ---
echo "mac-sudo.sh: building pouch (as you, not root)"
limit 900 as_user nice -n 19 cargo build -q --release -j 2 -p pouch
POUCH="${CARGO_TARGET_DIR:-$CODE/target}/release/pouch"
[ -x "$POUCH" ] || { echo "mac-sudo.sh: no $POUCH" >&2; exit 1; }
RUSTC=$(as_user rustc --version)
header() {
  echo "# $1"
  echo "# the Mac: macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string), $RUSTC, $("$POUCH" --version), $(date -u +%Y-%m-%d), as root through sudo (mac-sudo.sh)"
}

# --- 2. pouch tun: one utun, one ping, the bytes pouch read ---
echo "mac-sudo.sh: pouch tun"
"$POUCH" tun >"$S/tun.txt" 2>&1 &
TUNPID=$!
DEV=$(utun_of "$S/tun.txt")
ifconfig "$DEV" 10.9.0.1 10.9.0.2 mtu 1472 up
sleep 1
{ ifconfig "$DEV" | grep -E 'flags|inet '; } >"$S/tun-ifconfig.txt"
{ route -n get 10.9.0.2 | grep -E 'route to|interface'; } >"$S/tun-route.txt"
ping -c 1 -t 3 10.9.0.2 >"$S/tun-ping.txt" 2>&1 || true
sleep 1
kill "$TUNPID" 2>/dev/null || true
wait "$TUNPID" 2>/dev/null || true
TUNPID=
sleep 1

# --- 3. the VM half: Raghav's end, waiting for the Mac ---
as_user "$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "mac-sudo.sh: no lab VM $BOX (Before you start makes it)" >&2; exit 1; }
if ! as_user "$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running; then
  echo "mac-sudo.sh: starting the lab VM $BOX"
  STARTED_VM=1
  limit 300 as_user sh "$CODE/lab/linux-box.sh" start >/dev/null 2>&1
fi
VM_IP=$(L ip -4 -o address show lima0 | awk '{ split($4, a, "/"); print a[1] }')
MAC_IP=$(L ip -4 route show dev lima0 default | awk '{ print $3 }')
[ -n "$MAC_IP" ] || MAC_IP=${VM_IP%.*}.1
[ -n "$VM_IP" ] || { echo "mac-sudo.sh: the VM has no lima0 address" >&2; exit 1; }
# The VM's commands, as a file: linux-box.sh run copies the book (this
# scratch folder too) into the VM and runs it there, as the VM's user.
cat >"$S/vm-half.sh" <<'EOF'
#!/bin/sh
# Written by mac-sudo.sh: Raghav's end of the Mac-to-VM tunnel.
set -e
OUT=$1 MAC_IP=$2 VM_IP=$3
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd code
nice -n 19 cargo build -q --release -j 2 -p pouch
P=$(pwd)/target/release/pouch
sudo pkill -f 'release/pouch' 2>/dev/null || true
sudo ip link del pouch0 2>/dev/null || true
sudo timeout 120 "$P" tunnel --on "$VM_IP:7701" --peer "$MAC_IP:7700" \
  --name pouch0 >"$OUT/tunnel.txt" 2>&1 &
for _ in $(seq 1 50); do ip link show pouch0 >/dev/null 2>&1 && break; sleep 0.1; done
sudo sysctl -q -w net.ipv6.conf.pouch0.disable_ipv6=1
sudo ip addr add 10.9.0.2/24 dev pouch0
sudo ip link set pouch0 multicast off mtu 1472 up
sudo timeout 120 tcpdump -n -c 6 -i lima0 udp port 7701 >"$OUT/ekta.txt" 2>&1 &
sleep 1
touch "$OUT/ready"
wait
echo "vm-half: done"
EOF
chown "$U" "$S/vm-half.sh"
L sh -c "sudo rm -rf $VMOUT" >/dev/null 2>&1 || true
echo "mac-sudo.sh: the VM half (copies the book into $BOX and builds there)"
as_user sh "$CODE/lab/linux-box.sh" run "$BOOK" \
  "sh code/lab/out/$CH/mac-sudo/vm-half.sh $VMOUT $MAC_IP $VM_IP" >"$S/vm.log" 2>&1 &
VMJOB=$!
for _ in $(seq 1 600); do
  limit 10 L test -f "$VMOUT/ready" 2>/dev/null && break
  kill -0 "$VMJOB" 2>/dev/null || { cat "$S/vm.log" >&2; exit 1; }
  sleep 1
done
limit 10 L test -f "$VMOUT/ready" || { echo "mac-sudo.sh: the VM half never got ready" >&2; exit 1; }

# --- 4. the Mac's end: pouch tunnel, the rule book, three pings ---
echo "mac-sudo.sh: pouch tunnel --peer $VM_IP:$PORT_R"
"$POUCH" tunnel --peer "$VM_IP:$PORT_R" >"$S/tunnel.txt" 2>&1 &
TUNPID=$!
DEV=$(utun_of "$S/tunnel.txt")
ifconfig "$DEV" 10.9.0.1 10.9.0.2 mtu 1472 up
sleep 1
{ route -n get 10.9.0.2 | grep -E 'route to|interface'; } >"$S/tunnel-route.txt"
ping -c 3 -t 10 10.9.0.2 >"$S/tunnel-ping.txt" 2>&1 || true
sleep 1
kill "$TUNPID" 2>/dev/null || true
wait "$TUNPID" 2>/dev/null || true
TUNPID=
limit 20 L sh -c 'sudo pkill -f "release/pouch"; sudo pkill tcpdump' >/dev/null 2>&1 || true
for _ in $(seq 1 60); do kill -0 "$VMJOB" 2>/dev/null || break; sleep 1; done
kill "$VMJOB" 2>/dev/null || true
VMJOB=
limit 20 L cat "$VMOUT/tunnel.txt" >"$S/vm-tunnel.txt" 2>&1 || true
limit 20 L cat "$VMOUT/ekta.txt" >"$S/vm-ekta.txt" 2>&1 || true

# --- 5. the results, scrubbed: no home folder, no user or machine name ---
SCRUB='
import sys
home, user, *hosts = sys.argv[1:]
text = sys.stdin.read().replace(home, "~")
for h in sorted({h for h in hosts if h}, key=len, reverse=True):
    text = text.replace(h, "the-mac")
if user:
    text = text.replace(user, "$USER")
sys.stdout.write(text)
'
scrub() {
  python3 -c "$SCRUB" "$UHOME" "$U" "$(hostname)" "$(hostname -s)" \
    "$(scutil --get ComputerName 2>/dev/null || true)" \
    "$(scutil --get LocalHostName 2>/dev/null || true)"
}
section() { echo "## $1"; cat "$2"; }
{ header "sudo ./target/release/pouch tun; then sudo ifconfig $DEV 10.9.0.1 10.9.0.2 mtu 1472 up, route -n get 10.9.0.2, ping -c 1 10.9.0.2"
  section "pouch tun" "$S/tun.txt"
  section "ifconfig (the card's addresses)" "$S/tun-ifconfig.txt"
  section "route -n get 10.9.0.2" "$S/tun-route.txt"
  section "ping -c 1 10.9.0.2 (pouch tun only prints, so nobody answers)" "$S/tun-ping.txt"
} | scrub >"$RAW/$CH-mac-sudo-tun.txt"
{ header "sudo ./target/release/pouch tunnel --peer $VM_IP:7701; then sudo ifconfig utunN 10.9.0.1 10.9.0.2 mtu 1472 up, route -n get 10.9.0.2, ping -c 3 10.9.0.2"
  section "pouch tunnel (Ira's end, on the Mac)" "$S/tunnel.txt"
  section "route -n get 10.9.0.2" "$S/tunnel-route.txt"
  section "ping -c 3 10.9.0.2" "$S/tunnel-ping.txt"
} | scrub >"$RAW/$CH-mac-sudo-tunnel.txt"
{ echo "# pouch-lab$ sudo ./target/release/pouch tunnel --on $VM_IP:7701 --peer $MAC_IP:7700 --name pouch0; sudo tcpdump -n -c 6 -i lima0 udp port 7701"
  echo "# the lab VM, $(date -u +%Y-%m-%d), during mac-sudo.sh"
  section "pouch tunnel (Raghav's end, in the VM)" "$S/vm-tunnel.txt"
  section "tcpdump on the VM's side of the cable (Ekta's view)" "$S/vm-ekta.txt"
} | scrub >"$RAW/$CH-mac-sudo-vm.txt"

OK=1
grep -q 'opened TUN device utun' "$RAW/$CH-mac-sudo-tun.txt" || OK=
grep -q 'bytes 0-3: utun.s family header, 2' "$RAW/$CH-mac-sudo-tun.txt" || OK=
grep -q 'interface: utun' "$RAW/$CH-mac-sudo-tunnel.txt" || OK=
grep -q '3 packets transmitted, 3 packets received' "$RAW/$CH-mac-sudo-tunnel.txt" || OK=
if grep -l -e "$UHOME" -e /Users/ "$RAW/$CH"-mac-sudo-*.txt >/dev/null 2>&1; then
  echo "mac-sudo.sh: a results file names a home folder" >&2
  OK=
fi
ls "$RAW/$CH"-mac-sudo-*.txt | sed "s|^$BOOK/||"
if [ -n "$OK" ]; then
  echo "mac-sudo.sh: done; the utun, the rule book and the three pings are as the chapter says"
else
  echo "mac-sudo.sh: finished, but the results differ from what the chapter expects; see the files above" >&2
  exit 1
fi
