#!/bin/sh
# Chapter 3's sealed tunnel between two machines inside the lab VM (and
# Manav's, on the same cable). The same three machines as chapter 2's
# netns.sh; the difference is two typed keys, one per direction:
#   sudo sh ch03-seal/netns.sh up           # from code/: start
#   sudo ip netns exec ira ping -c 3 10.9.0.2
#   sudo sh ch03-seal/netns.sh down         # stop and remove everything
# Ira seals with KEY_IR and opens with KEY_RI; Raghav the other way round.
# Both are TEST KEYS made for the book from FIXED_SEED 20261213
# (splitmix64, code/lab/env.sh), typed here in the open: never use them,
# or any key typed on a command line, for anything real.
# Settings: IRA_PEER (default 192.0.2.2:7701) is where Ira's cards go;
# NAKED=1 leaves the keys out (chapter 2's tunnel); FLAGS adds pouch
# options to both (--quiet); MTU (default 1448) is the biggest packet the
# TUN devices take: 1,500 - 28 (IP and UDP) - 8 (counter) - 16 (seal).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
LOGS=${LOGS:-/tmp/pouch-ch03}
IRA_PEER=${IRA_PEER:-192.0.2.2:7701}
KEY_IR=${KEY_IR:-fd3ac3b82c1a909a75cf7f0c98511b12dad76965a080b8ea4775adb31c2a640c}
KEY_RI=${KEY_RI:-f11a97abe6c651616eb02654aec218be9a843d6a306fc387653e5b0162e67bfc}
NS="ira raghav manav"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces and TUN devices need root)" >&2; exit 1; }

down() {
  pkill -f 'release/pouch (tunnel|tamper)' 2>/dev/null || true
  # Delete each cable end here, at once: left to the namespace's removal,
  # it can linger a moment, and an `up` straight after would find it.
  for n in $NS; do ip link del "v-$n" 2>/dev/null || true; done
  for n in $NS; do ip netns del "$n" 2>/dev/null || true; done
  ip link del wire 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    gone=1
    for n in $NS; do ip link show "v-$n" >/dev/null 2>&1 && gone=; done
    ip link show wire >/dev/null 2>&1 && gone=
    [ -n "$gone" ] && break
    sleep 0.1
  done
}
# card NS ADDR: wait for pouch's TUN device, then give it its address and
# switch it on (IPv6 off, so the only packets on it are ours).
card() {
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    ip -n "$1" link show pouch0 >/dev/null 2>&1 && break
    sleep 0.1
  done
  ip netns exec "$1" sysctl -q -w net.ipv6.conf.pouch0.disable_ipv6=1
  ip -n "$1" addr add "$2" dev pouch0
  ip -n "$1" link set pouch0 mtu "${MTU:-1448}" up
}
up() {
  [ -x "$POUCH" ] || { echo "netns.sh: build pouch first: cd code && cargo build --release" >&2; exit 1; }
  down
  mkdir -p "$LOGS"
  ip link add wire type bridge
  ip link set wire up
  i=1
  for n in $NS; do
    ip netns add "$n"
    ip link add "v-$n" type veth peer name eth0 netns "$n"
    ip link set "v-$n" master wire up
    ip -n "$n" addr add "192.0.2.$i/24" dev eth0
    ip -n "$n" link set eth0 up
    ip -n "$n" link set lo up
    i=$((i + 1))
  done
  if [ "${NAKED:-}" = 1 ]; then IRA_KEYS='' RAGHAV_KEYS=''
  else
    IRA_KEYS="--seal-key $KEY_IR --open-key $KEY_RI"
    RAGHAV_KEYS="--seal-key $KEY_RI --open-key $KEY_IR"
  fi
  # shellcheck disable=SC2086
  ip netns exec raghav "$POUCH" tunnel --on 192.0.2.2:7701 \
    --peer 192.0.2.1:7700 --name pouch0 $RAGHAV_KEYS ${FLAGS:-} \
    >"$LOGS/raghav.txt" 2>&1 &
  # shellcheck disable=SC2086
  ip netns exec ira "$POUCH" tunnel --on 192.0.2.1:7700 \
    --peer "$IRA_PEER" --name pouch0 $IRA_KEYS ${FLAGS:-} \
    >"$LOGS/ira.txt" 2>&1 &
  card raghav 10.9.0.2/24
  card ira 10.9.0.1/24
  sleep 0.3
  what=sealed; [ "${NAKED:-}" = 1 ] && what=naked
  echo "netns.sh: ira 192.0.2.1 (tunnel 10.9.0.1), raghav 192.0.2.2 (tunnel 10.9.0.2), manav 192.0.2.3; $what; logs in $LOGS"
}
case ${1:-} in
  up) up ;;
  down) down ;;
  *) echo "usage: sudo sh ch03-seal/netns.sh up|down" >&2; exit 1 ;;
esac
