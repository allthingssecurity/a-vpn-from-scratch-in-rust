#!/bin/sh
# Chapter 4's tunnel between two machines inside the lab VM: chapter 3's
# three machines, sealed as in chapter 3, but with ONE typed secret for
# both directions. Each pouch picks a fresh 16-byte salt every time it
# starts (from /dev/urandom), sends it in the open in front of every card,
# and Kdf2(salt, secret) makes the keys:
#   sudo sh ch04-fingerprint/netns.sh up           # from code/: start
#   sudo ip netns exec ira ping -c 3 10.9.0.2
#   sudo sh ch04-fingerprint/netns.sh down         # stop, remove everything
# SECRET is a TEST SECRET made for the book from FIXED_SEED 20261213
# (splitmix64, code/lab/env.sh), typed here in the open: never use it, or
# any secret typed on a command line, for anything real.
# Settings: IRA_PEER (default 192.0.2.2:7701) is where Ira's cards go;
# FLAGS adds pouch options to both (--quiet); MTU (default 1432) is the
# biggest packet the TUN devices take: 1,500 - 28 (IP and UDP) - 16 (salt)
# - 8 (counter) - 16 (seal).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
LOGS=${LOGS:-/tmp/pouch-ch04}
IRA_PEER=${IRA_PEER:-192.0.2.2:7701}
SECRET=${SECRET:-1cddb9903bafa492fbc4a107e4888f1829d86f347126e516cd709afa70b87ee6}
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
  ip -n "$1" link set pouch0 mtu "${MTU:-1432}" up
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
  # shellcheck disable=SC2086
  ip netns exec raghav "$POUCH" tunnel --on 192.0.2.2:7701 \
    --peer 192.0.2.1:7700 --name pouch0 --secret "$SECRET" --side raghav \
    ${FLAGS:-} >"$LOGS/raghav.txt" 2>&1 &
  # shellcheck disable=SC2086
  ip netns exec ira "$POUCH" tunnel --on 192.0.2.1:7700 \
    --peer "$IRA_PEER" --name pouch0 --secret "$SECRET" --side ira \
    ${FLAGS:-} >"$LOGS/ira.txt" 2>&1 &
  card raghav 10.9.0.2/24
  card ira 10.9.0.1/24
  sleep 0.3
  echo "netns.sh: ira 192.0.2.1 (tunnel 10.9.0.1), raghav 192.0.2.2 (tunnel 10.9.0.2), manav 192.0.2.3; one secret, a new salt each start; logs in $LOGS"
}
case ${1:-} in
  up) up ;;
  down) down ;;
  *) echo "usage: sudo sh ch04-fingerprint/netns.sh up|down" >&2; exit 1 ;;
esac
