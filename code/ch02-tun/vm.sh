#!/bin/sh
# Chapter 2's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator (making a
# network card, namespaces, tcpdump). run.sh calls it through
# linux-box.sh run; it writes one file per run into OUT.
#   sh code/ch02-tun/vm.sh OUT [MAC_IP VM_IP]
# Network namespaces stand in for machines (netns.sh).
set -e
OUT=$1
MAC_IP=${2:-}
VM_IP=${3:-}
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch
POUCH=$(pwd)/target/release/pouch

cleanup() {
  sudo pkill -f 'release/pouch (tun|tunnel|tamper|listen)' 2>/dev/null || true
  sudo pkill tcpdump 2>/dev/null || true
  sudo sh "$(pwd)/ch02-tun/netns.sh" down 2>/dev/null || true
  sudo ip link del pouch0 2>/dev/null || true
  sudo ip link del pouch1 2>/dev/null || true
}
trap cleanup EXIT INT TERM
cleanup
# wait_dev NS NAME: until the TUN device exists (pouch makes it).
wait_dev() {
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    sudo ip $1 link show "$2" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  echo "vm.sh: no device $2" >&2
  return 1
}

# --- 1. as an ordinary user: Linux says no at the ioctl ---
"$POUCH" tun --name pouch0 >"$OUT/nonroot.txt" 2>&1 || true

# --- 2. as root: one real ping, read from the card ---
# (IPv6 stays on here, so the system's own first packets show too.)
sudo timeout 6 "$POUCH" tun --name pouch0 >"$OUT/show.txt" 2>&1 &
wait_dev "" pouch0
sudo ip addr add 10.9.0.1/24 dev pouch0
sudo ip link set pouch0 up
ip -brief address show pouch0 >"$OUT/show-addr.txt"
ip route show dev pouch0 >"$OUT/show-route.txt"
ip route get 10.9.0.2 >>"$OUT/show-route.txt"
sleep 1
ping -c 1 -W 1 10.9.0.2 >"$OUT/show-ping.txt" 2>&1 || true
wait

# --- 3. Raghav's quick fix: no IFF_NO_PI ---
sudo timeout 4 "$POUCH" tun --name pouch0 --packet-info >"$OUT/show-pi.txt" 2>&1 &
wait_dev "" pouch0
sudo ip addr add 10.9.0.1/24 dev pouch0
sudo ip link set pouch0 up
sleep 1
ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1 || true
wait

# --- 4. two machines in one VM: namespaces on a bridge (netns.sh) ---
E() { n=$1; shift; sudo ip netns exec "$n" "$@"; }
# tunnels NAME [VAR=VALUE...]: start netns.sh with those settings, and
# keep its two logs as NAME-ira.txt and NAME-raghav.txt when stopped.
LAST=
tunnels() {
  LAST=$1; shift
  sudo env LOGS="$OUT/logs" "$@" sh "$(pwd)/ch02-tun/netns.sh" up >/dev/null
}
stop_tunnels() {
  sudo sh "$(pwd)/ch02-tun/netns.sh" down
  sleep 0.3
  cp "$OUT/logs/ira.txt" "$OUT/$LAST-ira.txt"
  cp "$OUT/logs/raghav.txt" "$OUT/$LAST-raghav.txt"
}

# 4a. the naked tunnel, with Ekta watching Ira's cable
tunnels tunnel
{ echo "# ip -n ira route"; E ira ip route
  echo "# ip -n ira route get 10.9.0.2"; E ira ip route get 10.9.0.2
  echo "# ip -n ira route get 192.0.2.2"; E ira ip route get 192.0.2.2
} >"$OUT/routes.txt"
# Only the tunnel's port: the VM's own mDNS announcer sometimes greets the
# new cable (an IPv6 note to ff02::fb), and would take one of the counted
# places.
E ira timeout 8 tcpdump -n -X -c 2 -i eth0 udp port 7700 >"$OUT/ekta.txt" 2>&1 &
# The first ping's hops, on one clock: each namespace's cable and TUN.
E ira timeout 8 tcpdump -n -tt -i any -c 4 'icmp or udp port 7700' >"$OUT/hops-ira.txt" 2>&1 &
E raghav timeout 8 tcpdump -n -tt -i any -c 4 'icmp or udp port 7700' >"$OUT/hops-raghav.txt" 2>&1 &
sleep 1
E ira ping -c 3 10.9.0.2 >"$OUT/tunnel-ping.txt" 2>&1
wait
stop_tunnels

# 4b. Manav on the path: Ira's cards go to his relay, which changes one
# byte (44: the first byte of ping's pattern) and redoes the sums.
tunnels manav IRA_PEER=192.0.2.3:7702
E manav timeout 6 "$POUCH" tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 \
  --set 44=4d >"$OUT/manav-tamper.txt" 2>&1 &
sleep 0.5
E ira ping -c 2 10.9.0.2 >"$OUT/manav-ping.txt" 2>&1 || true
wait
stop_tunnels

# 4c. Raghav's quick fix in the tunnel: his card opened without IFF_NO_PI
tunnels pi RAGHAV_FLAGS=--packet-info
E ira ping -c 2 -W 1 10.9.0.2 >"$OUT/pi-ira-ping.txt" 2>&1 || true
E raghav ping -c 2 -W 1 10.9.0.1 >"$OUT/pi-raghav-ping.txt" 2>&1 || true
stop_tunnels

# 4d. timing: plain ping on the cable against ping through the tunnel,
# three runs of 50 each, back to back, pouch printing nothing.
tunnels timing FLAGS=--quiet
med() { grep -o 'time=[0-9.]*' | cut -d= -f2 | sort -n |
  awk '{ a[NR] = $1 } END { printf "%d replies, median %.3f ms, fastest %.3f ms, slowest %.3f ms\n", NR, a[int((NR + 1) / 2)], a[1], a[NR] }'; }
{ for r in 1 2 3; do
    printf 'run %s, plain 192.0.2.2:  ' "$r"; E ira ping -c 50 -i 0.05 192.0.2.2 | med
    printf 'run %s, tunnel 10.9.0.2:  ' "$r"; E ira ping -c 50 -i 0.05 10.9.0.2 | med
  done; } >"$OUT/timing.txt"
stop_tunnels

# 4e. the biggest card: a 1,500-byte ping through the tunnel, with the
# TUN devices taking 1,500 (too much) and then 1,472.
tunnels mtu1500 MTU=1500
E ira ping -c 1 -W 1 -s 1472 10.9.0.2 >"$OUT/mtu1500-ping.txt" 2>&1 || true
stop_tunnels
tunnels mtu1472
E ira ip link show pouch0 >"$OUT/mtu1472-link.txt"
E ira ping -c 1 -W 1 -s 1472 10.9.0.2 >"$OUT/mtu1472-ping.txt" 2>&1 || true
stop_tunnels

# --- 5. "root forever": what sudo in front of cargo does ---
{ echo "# sudo cargo build --release"; sudo cargo build --release 2>&1 || true
  echo "# sudo ip tuntap add dev pouch1 mode tun user $(id -un), then as yourself:"
  sudo ip tuntap add dev pouch1 mode tun user "$(id -un)"
  timeout 1 "$POUCH" tun --name pouch1 2>&1 || true
  sudo ip link del pouch1
} >"$OUT/root-forever.txt"

# --- 6. the VM's half of Mac utun -> UDP -> VM tun (no sudo on the Mac):
# run.sh sends chapter 1's hand-made card from the Mac while this waits.
if [ -n "$MAC_IP" ]; then
  sudo timeout 15 "$POUCH" tunnel --on "$VM_IP:7701" --peer "$MAC_IP:7700" \
    --name pouch0 >"$OUT/machalf-tunnel.txt" 2>&1 &
  wait_dev "" pouch0
  sudo sysctl -q -w net.ipv6.conf.pouch0.disable_ipv6=1
  sudo ip addr add 10.9.0.2/24 dev pouch0
  sudo ip link set pouch0 multicast off mtu 1472 up
  timeout 14 "$POUCH" listen --on 10.9.0.2:9000 --count 1 --answer \
    >"$OUT/machalf-listen.txt" 2>&1 &
  sudo timeout 14 tcpdump -n -X -c 2 -i lima0 udp port 7701 >"$OUT/machalf-ekta.txt" 2>&1 &
  touch "$OUT/machalf-ready"
  wait
fi
echo "vm.sh: done"
