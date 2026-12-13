#!/bin/sh
# Chapter 3's runs inside the lab VM (pouch-lab), as the VM's own user,
# with sudo inside the VM where Linux asks for the administrator (network
# cards, namespaces, tcpdump). run.sh calls it through linux-box.sh run;
# it writes one file per run into OUT.
#   sh code/ch03-seal/vm.sh OUT
# Network namespaces stand in for machines (netns.sh).
set -e
OUT=$1
sudo rm -rf "$OUT"; mkdir -p "$OUT"
cd "$(dirname "$0")/.."
nice -n 19 cargo build -q --release -j 2 -p pouch
NETNS="$(pwd)/ch03-seal/netns.sh"
POUCH=$(pwd)/target/release/pouch

cleanup() {
  sudo pkill -f 'release/pouch (tunnel|tamper)' 2>/dev/null || true
  sudo pkill tcpdump 2>/dev/null || true
  sudo sh "$NETNS" down 2>/dev/null || true
}
trap cleanup EXIT INT TERM
cleanup
E() { n=$1; shift; sudo ip netns exec "$n" "$@"; }
# tunnels NAME [VAR=VALUE...]: start netns.sh with those settings, and
# keep its two logs as NAME-ira.txt and NAME-raghav.txt when stopped.
LAST=
tunnels() {
  LAST=$1; shift
  sudo env LOGS="$OUT/logs" "$@" sh "$NETNS" up >"$OUT/$LAST-up.txt"
}
stop_tunnels() {
  sudo sh "$NETNS" down
  sleep 0.3
  cp "$OUT/logs/ira.txt" "$OUT/$LAST-ira.txt"
  cp "$OUT/logs/raghav.txt" "$OUT/$LAST-raghav.txt"
}

# 1. The wall, rerun: chapter 2's naked tunnel, and what Ekta reads.
tunnels naked NAKED=1
E ira timeout 6 tcpdump -n -X -c 1 -i eth0 udp port 7701 >"$OUT/naked-ekta.txt" 2>&1 &
sleep 1
E ira ping -c 1 10.9.0.2 >"$OUT/naked-ping.txt" 2>&1
wait
stop_tunnels

# 2. The sealed tunnel: three pings, Ekta's view, and the first ping's
# hops on the VM's one clock (each namespace's cable and TUN).
tunnels sealed
E ira timeout 8 tcpdump -n -X -c 2 -i eth0 udp port 7701 >"$OUT/sealed-ekta.txt" 2>&1 &
E ira timeout 8 tcpdump -n -tt -i any -c 4 'icmp or udp' >"$OUT/hops-ira.txt" 2>&1 &
E raghav timeout 8 tcpdump -n -tt -i any -c 4 'icmp or udp' >"$OUT/hops-raghav.txt" 2>&1 &
sleep 1
E ira ping -c 3 10.9.0.2 >"$OUT/sealed-ping.txt" 2>&1
wait
stop_tunnels

# 2b. The same tunnel stopped and started again: the counter starts again
# at 0 under the same typed key (the chapter's wall). Ekta's first card.
tunnels restart
E ira timeout 6 tcpdump -n -X -c 1 -i eth0 udp port 7701 >"$OUT/restart-ekta.txt" 2>&1 &
sleep 1
E ira ping -c 1 10.9.0.2 >"$OUT/restart-ping.txt" 2>&1
wait
stop_tunnels

# 3. Manav on the path again: Ira's cards go to his relay, which changes
# byte 44 of every card (as in chapter 2) and passes it on.
tunnels manav IRA_PEER=192.0.2.3:7702
E manav timeout 6 "$POUCH" tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 \
  --set 44=4d >"$OUT/manav-tamper.txt" 2>&1 &
sleep 0.5
E ira ping -c 2 -W 1 10.9.0.2 >"$OUT/manav-ping.txt" 2>&1 || true
wait
stop_tunnels

# 4. The biggest card: a ping of 1,448 bytes, the TUN's new limit.
tunnels mtu
E ira ip link show pouch0 >"$OUT/mtu-link.txt"
E ira ping -c 1 -W 1 -s $((1448 - 28)) 10.9.0.2 >"$OUT/mtu-ping.txt" 2>&1 || true
stop_tunnels

# 5. Timing: through the naked tunnel against through the sealed one,
# three runs of 50 each, back to back, pouch printing nothing.
med() { grep -o 'time=[0-9.]*' | cut -d= -f2 | sort -n |
  awk '{ a[NR] = $1 } END { printf "%d replies, median %.3f ms, fastest %.3f ms, slowest %.3f ms\n", NR, a[int((NR + 1) / 2)], a[1], a[NR] }'; }
: >"$OUT/timing.txt"
for r in 1 2 3; do
  tunnels timing-naked NAKED=1 FLAGS=--quiet
  printf 'run %s, naked 10.9.0.2:   ' "$r" >>"$OUT/timing.txt"
  E ira ping -c 50 -i 0.05 10.9.0.2 | med >>"$OUT/timing.txt"
  stop_tunnels
  tunnels timing-sealed FLAGS=--quiet
  printf 'run %s, sealed 10.9.0.2:  ' "$r" >>"$OUT/timing.txt"
  E ira ping -c 50 -i 0.05 10.9.0.2 | med >>"$OUT/timing.txt"
  stop_tunnels
done
echo "vm.sh: done"
