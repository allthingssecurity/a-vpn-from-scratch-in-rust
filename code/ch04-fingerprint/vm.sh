#!/bin/sh
# Chapter 4's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator (network
# cards, namespaces, tcpdump). run.sh calls it through linux-box.sh run;
# it writes one file per run into OUT.
#   sh code/ch04-fingerprint/vm.sh OUT
# Network namespaces stand in for machines (netns.sh). The salts come from
# /dev/urandom, so the bytes differ on every run: that is the point.
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch
NET3="$(pwd)/ch03-seal/netns.sh"
NET4="$(pwd)/ch04-fingerprint/netns.sh"
POUCH=$(pwd)/target/release/pouch

cleanup() {
  sudo pkill -f 'release/pouch (tunnel|tamper)' 2>/dev/null || true
  sudo pkill tcpdump 2>/dev/null || true
  sudo sh "$NET4" down 2>/dev/null || true
}
trap cleanup EXIT INT TERM
cleanup
E() { n=$1; shift; sudo ip netns exec "$n" "$@"; }
LAST= NET=
tunnels() { # tunnels NETNS NAME [VAR=VALUE...]
  NET=$1 LAST=$2; shift 2
  sudo env LOGS="$OUT/logs" "$@" sh "$NET" up >"$OUT/$LAST-up.txt"
}
stop_tunnels() {
  sudo sh "$NET" down
  sleep 0.3
  cp "$OUT/logs/ira.txt" "$OUT/$LAST-ira.txt"
  cp "$OUT/logs/raghav.txt" "$OUT/$LAST-raghav.txt"
}
# first_card NAME: Ekta's capture of Ira's first card, during one ping.
first_card() {
  E ira timeout 6 tcpdump -n -X -c 1 -i eth0 udp port 7701 >"$OUT/$LAST-ekta.txt" 2>&1 &
  sleep 1
  E ira ping -c 1 10.9.0.2 >"$OUT/$LAST-ping.txt" 2>&1
  wait
}

# 1. The wall, rerun: chapter 3's two typed keys, started twice.
tunnels "$NET3" wall1; first_card; stop_tunnels
tunnels "$NET3" wall2; first_card; stop_tunnels

# 2. One typed secret, a fresh salt at each start: three pings, Ekta's
# view of the first two cards, and the first ping's hops on the VM's one
# clock (each namespace's cable and TUN).
tunnels "$NET4" salted
E ira timeout 8 tcpdump -n -X -c 2 -i eth0 udp port 7701 >"$OUT/salted-ekta.txt" 2>&1 &
E ira timeout 8 tcpdump -n -tt -i any -c 4 'icmp or udp' >"$OUT/hops-ira.txt" 2>&1 &
E raghav timeout 8 tcpdump -n -tt -i any -c 4 'icmp or udp' >"$OUT/hops-raghav.txt" 2>&1 &
sleep 1
E ira ping -c 3 10.9.0.2 >"$OUT/salted-ping.txt" 2>&1
wait
stop_tunnels

# 3. The same, stopped and started again, twice: a new salt each time.
tunnels "$NET4" restart1; first_card; stop_tunnels
tunnels "$NET4" restart2; first_card; stop_tunnels

# 4. Manav on the path changes the first byte of the salt.
tunnels "$NET4" manav IRA_PEER=192.0.2.3:7702
E manav timeout 6 "$POUCH" tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 \
  --set 0=00 >"$OUT/manav-tamper.txt" 2>&1 &
sleep 0.5
E ira ping -c 2 -W 1 10.9.0.2 >"$OUT/manav-ping.txt" 2>&1 || true
wait
stop_tunnels

# 5. The biggest card: a ping of 1,432 bytes, the TUN's new limit.
tunnels "$NET4" mtu
E ira ip link show pouch0 >"$OUT/mtu-link.txt"
E ira ping -c 1 -W 1 -s $((1432 - 28)) 10.9.0.2 >"$OUT/mtu-ping.txt" 2>&1 || true
stop_tunnels
echo "vm.sh: done"
