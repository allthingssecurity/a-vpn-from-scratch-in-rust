#!/bin/sh
# Chapter 2, "A network card made of software (TUN)": reruns every output
# the chapter quotes, into results/raw/ch02-*.txt.
#   sh code/ch02-tun/run.sh
# Needs the lab VM pouch-lab ("Before you start"). No sudo on the Mac: the
# Mac part opens no network card, it shows macOS refusing one to an
# ordinary user, and sends chapter 1's hand-made card into the VM's TUN.
# The steps that need sudo on the Mac are printed at the end, for a person
# to run; their outputs are not made here. Inside the VM, vm.sh uses sudo
# (making network cards and namespaces needs root there).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../lab/env.sh"
CH=ch02
RAW=$RESULTS/raw
SCRATCH=$OUT/$CH
VMOUT=/tmp/pouch-ch02
mkdir -p "$RAW" "$SCRATCH"
cd "$CODE"
L() { nice -n 10 "$LIMACTL" shell --workdir / "$BOX" "$@"; }

busy() { lsof -nP -iUDP:"$PORT_FIRST-$PORT_LAST" >/dev/null 2>&1; }
cleanup() {
  pkill -f 'release/pouch (listen|carry)' 2>/dev/null || true
  L sh -c 'sudo pkill -f "release/pouch"; sudo pkill tcpdump' >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do busy || break; sleep 1; done
if busy; then echo "$CH: a port in $PORT_FIRST-$PORT_LAST is busy" >&2; exit 1; fi

nice -n 19 cargo build -q --release -j 2 -p pouch
POUCH="${CARGO_TARGET_DIR:-$CODE/target}/release/pouch"
VMINFO=
header() {
  echo "# $1"
  if [ "$2" = vm ]; then
    echo "# the lab VM: $VMINFO, $(date -u +%Y-%m-%d)"
  else
    echo "# the Mac: macOS $(sw_vers -productVersion), $(sysctl -n machdep.cpu.brand_string), $(rustc --version), $(date -u +%Y-%m-%d)"
  fi
}

# --- by hand, then by python3; the tests ---
{ header "python3 code/ch02-tun/byhand.py --answers ($(python3 --version))"
  python3 "$HERE/byhand.py" --answers; } >"$RAW/$CH-byhand.txt"
{ header "cargo test -p pouch (packet, tun_linux, tun_macos)"
  nice -n 19 cargo test -q -j 2 -p pouch -- packet tun_ 2>&1 | grep -E '^test |test result' ; } >"$RAW/$CH-test.txt"

# --- the Mac, as an ordinary user: macOS refuses to make a utun ---
{ header "cargo run -q --release -- tun"
  "$POUCH" tun 2>&1 || echo "(exit status $?)"; } >"$RAW/$CH-mac-nonroot.txt"
# The Mac's rule book, before any TUN: where would a card for 10.9.0.2 go?
# (Only the "route to" and "interface" lines: the rest names this Mac's
# own network.)
{ header "route -n get 10.9.0.2; route -n get 192.168.64.2; ping -c 2 10.9.0.2"
  route -n get 10.9.0.2 | grep -E 'route to|interface'
  route -n get "$(L ip -4 -o address show lima0 | awk '{ split($4, a, "/"); print a[1] }')" |
    grep -E 'route to|interface'
  ping -c 2 -t 4 10.9.0.2 2>&1 | grep -E 'transmitted|timeout' || true
} >"$RAW/$CH-mac-routes.txt"
SDK=$(xcrun --show-sdk-path)
{ header "grep -E 'define[[:space:]]+AF_INET6?[[:space:]]' \$(xcrun --show-sdk-path)/usr/include/sys/socket.h"
  grep -E 'define[[:space:]]+AF_INET6?[[:space:]]' "$SDK/usr/include/sys/socket.h"; } >"$RAW/$CH-af-mac.txt"

# --- the lab VM ---
"$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX" ||
  { echo "$CH: no lab VM $BOX: sh code/lab/setup.sh vm" >&2; exit 1; }
"$LIMACTL" list "$BOX" 2>/dev/null | grep -q Running || sh "$CODE/lab/linux-box.sh" start
VMINFO=$(L sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m)"')
VM_IP=$(L ip -4 -o address show lima0 | awk '{ split($4, a, "/"); print a[1] }')
MAC_IP=$(L ip -4 route show dev lima0 default | awk '{ print $3 }')
[ -n "$MAC_IP" ] || MAC_IP=${VM_IP%.*}.1
{ header "pouch-lab$ grep -E 'define[[:space:]]+(AF|PF)_INET6?[[:space:]]' /usr/include/*/bits/socket.h" vm
  L sh -c "grep -hE 'define[[:space:]]+(AF|PF)_INET6?[[:space:]]' /usr/include/*/bits/socket.h"; } >"$RAW/$CH-af-linux.txt"

# vm.sh runs everything inside, then waits for the Mac's card (section 6).
L sh -c "sudo rm -f $VMOUT/machalf-ready" >/dev/null 2>&1 || true
sh "$CODE/lab/linux-box.sh" run "$BOOK" "sh code/ch02-tun/vm.sh $VMOUT $MAC_IP $VM_IP" >"$SCRATCH/vm.log" 2>&1 &
VMJOB=$!
for _ in $(seq 1 240); do
  L test -f "$VMOUT/machalf-ready" 2>/dev/null && break
  kill -0 $VMJOB 2>/dev/null || { cat "$SCRATCH/vm.log" >&2; exit 1; }
  sleep 1
done
sleep 2
{ header "cargo run -q --release -- carry --to $VM_IP:7701 send revati-v3.pdf (into the VM's TUN)"
  "$POUCH" carry --to "$VM_IP:$PORT_R" send revati-v3.pdf; } >"$RAW/$CH-machalf-mac.txt"
wait $VMJOB
grep -q 'vm.sh: done' "$SCRATCH/vm.log" || { cat "$SCRATCH/vm.log" >&2; exit 1; }
rm -rf "$SCRATCH/vm"
"$LIMACTL" copy -r "$BOX:$VMOUT" "$SCRATCH/vm" >/dev/null
V=$SCRATCH/vm
keep() { # keep NAME "command as the chapter writes it" FILES...
  name=$1 cmd=$2; shift 2
  { header "$cmd" vm; for f in "$@"; do
      [ $# -gt 1 ] && echo "## $f"
      cat "$V/$f"; done; } >"$RAW/$CH-$name.txt"
}
keep vm-nonroot "pouch-lab$ ./target/release/pouch tun --name pouch0" nonroot.txt
keep vm-show "pouch-lab$ sudo ./target/release/pouch tun --name pouch0; then sudo ip addr add 10.9.0.1/24 dev pouch0, sudo ip link set pouch0 up, ping -c 1 10.9.0.2" \
  show.txt show-addr.txt show-route.txt show-ping.txt
keep vm-show-pi "pouch-lab$ sudo ./target/release/pouch tun --name pouch0 --packet-info (the same steps)" show-pi.txt
{ header "pouch-lab$ sudo sh ch02-tun/netns.sh up (from code/)" vm
  L sh -c "cd ~/work/$(basename "$BOOK")/code && sudo sh ch02-tun/netns.sh up && sudo sh ch02-tun/netns.sh down"
} >"$RAW/$CH-netns-up.txt"
keep routes "pouch-lab$ sudo sh code/ch02-tun/netns.sh up; then ip route in ira" routes.txt
keep tunnel "pouch-lab$ sudo ip netns exec ira ping -c 3 10.9.0.2" tunnel-ping.txt tunnel-ira.txt tunnel-raghav.txt
keep ekta "pouch-lab$ sudo ip netns exec ira tcpdump -n -X -c 2 -i eth0 udp port 7700" ekta.txt
keep hops "pouch-lab$ sudo ip netns exec ira tcpdump -n -tt -i any -c 4 'icmp or udp port 7700' (and the same in raghav), during the ping" hops-ira.txt hops-raghav.txt
keep manav "pouch-lab$ sudo ip netns exec manav ./target/release/pouch tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 --set 44=4d (Ira's peer: 192.0.2.3:7702)" \
  manav-tamper.txt manav-ping.txt manav-ira.txt manav-raghav.txt
keep pi-break "pouch-lab$ sudo env RAGHAV_FLAGS=--packet-info sh code/ch02-tun/netns.sh up; then ping both ways" \
  pi-ira-ping.txt pi-raghav-ping.txt pi-ira.txt pi-raghav.txt
keep mtu "pouch-lab$ sudo env MTU=1500 sh code/ch02-tun/netns.sh up; sudo ip netns exec ira ping -c 1 -s 1472 10.9.0.2; then with MTU 1472 (the default)" \
  mtu1500-ping.txt mtu1500-ira.txt mtu1472-link.txt mtu1472-ping.txt mtu1472-ira.txt mtu1472-raghav.txt
keep timing "pouch-lab$ sudo ip netns exec ira ping -c 50 -i 0.05 192.0.2.2, then 10.9.0.2 (three runs each, pouch --quiet)" timing.txt
keep root-forever "pouch-lab$ sudo cargo build --release; sudo ip tuntap add dev pouch1 mode tun user \$USER" root-forever.txt
keep machalf-vm "pouch-lab$ sudo ./target/release/pouch tunnel --on $VM_IP:7701 --peer $MAC_IP:7700 --name pouch0; ./target/release/pouch listen --on 10.9.0.2:9000 --answer" \
  machalf-tunnel.txt machalf-listen.txt machalf-ekta.txt
# The VM's own user name appears in one line; the book's files never name a login.
sed -i '' "s/ user $(L id -un), / user \$USER, /" "$RAW/$CH-root-forever.txt"

# --- the checks: the numbers the chapter quotes are still there ---
grep -q 'connect(utun control): Operation not permitted' "$RAW/$CH-mac-nonroot.txt"
grep -q 'interface: bridge' "$RAW/$CH-mac-routes.txt"
grep -q 'AF_INET6.*30' "$RAW/$CH-af-mac.txt"
grep -q 'AF_INET6.*PF_INET6' "$RAW/$CH-af-linux.txt"
grep -q 'PF_INET6.*10' "$RAW/$CH-af-linux.txt"
grep -q 'ioctl(TUNSETIFF): Operation not permitted' "$RAW/$CH-vm-nonroot.txt"
grep -q 'read 84 bytes: IPv4 10.9.0.1 to 10.9.0.2, 84 bytes, hops left 64, ICMP echo request' "$RAW/$CH-vm-show.txt"
grep -q '0000  00 00 08 00 45' "$RAW/$CH-vm-show-pi.txt"
grep -q '0000  00 00 86 dd 60' "$RAW/$CH-vm-show-pi.txt"
grep -q '10.9.0.2 dev pouch0 src 10.9.0.1' "$RAW/$CH-routes.txt"
grep -q '3 packets transmitted, 3 received' "$RAW/$CH-tunnel.txt"
grep -q 'IP 192.0.2.1.7700 > 192.0.2.2.7701: UDP, length 84' "$RAW/$CH-ekta.txt"
grep -q 'pouch0 In  IP 10.9.0.2 > 10.9.0.1: ICMP echo reply' "$RAW/$CH-hops.txt"
grep -q 'byte 44 was 0x10, now 0x4d' "$RAW/$CH-manav.txt"
grep -q 'wrong data byte #16 should be 0x10 but was 0x4d' "$RAW/$CH-manav.txt"
grep -q '2 packets transmitted, 2 received' "$RAW/$CH-manav.txt"
[ "$(grep -c '2 packets transmitted, 0 received' "$RAW/$CH-pi-break.txt")" = 2 ]
grep -q 'pouch0 refused them: Invalid argument' "$RAW/$CH-pi-break.txt"
[ "$(grep -c '50 replies' "$RAW/$CH-timing.txt")" = 6 ]
grep -q 'Ekta saw: 192.0.2.1:7700 to 192.0.2.2:7701, 1528 bytes' "$RAW/$CH-mtu.txt"
grep -q 'the TUN gave 1468 bytes' "$RAW/$CH-mtu.txt"
grep -q 'a piece from byte 1448 of a cut packet' "$RAW/$CH-mtu.txt"
[ "$(grep -c '1 packets transmitted, 1 received' "$RAW/$CH-mtu.txt")" = 2 ]
grep -q "command not found" "$RAW/$CH-root-forever.txt"
grep -q "^opened TUN device pouch1" "$RAW/$CH-root-forever.txt"
grep -q 'text: send revati-v3.pdf' "$RAW/$CH-machalf-vm.txt"
grep -q 'UDP port 9000 to 40000' "$RAW/$CH-machalf-vm.txt"
grep -q "IP $VM_IP.7701 > $MAC_IP.7700: UDP, length 46" "$RAW/$CH-machalf-vm.txt"
if grep -l -e "$HOME" -e /Users/ -e /home/ "$RAW/$CH"-*.txt >/dev/null 2>&1; then
  echo "$CH: a results file names a home folder" >&2
  exit 1
fi
cleanup
if busy; then echo "$CH: a party is still listening" >&2; exit 1; fi
echo "$CH: all runs match the book (results/raw/$CH-*.txt)"
cat <<EON
$CH: the Mac steps that need sudo (run them yourself, once; not run here).
All of them in one go, from code/: sudo sh ch02-tun/mac-sudo.sh (results/raw/ch02-mac-sudo-*.txt). By hand:
  cd code && cargo build --release
  sudo ./target/release/pouch tun
      (second terminal: sudo ifconfig utunN 10.9.0.1 10.9.0.2 up; ping -c 1 10.9.0.2)
  sudo ./target/release/pouch tunnel --peer $VM_IP:7701
      (in the VM: sudo ./target/release/pouch tunnel --on 0.0.0.0:7701 --peer $MAC_IP:7700 --name pouch0,
       sudo ip addr add 10.9.0.2/24 dev pouch0, sudo ip link set pouch0 up;
       on the Mac: sudo ifconfig utunN 10.9.0.1 10.9.0.2 up; ping -c 3 10.9.0.2)
EON
