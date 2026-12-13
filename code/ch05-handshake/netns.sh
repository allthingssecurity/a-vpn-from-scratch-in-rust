#!/bin/sh
# Chapter 5's handshake against the Linux kernel's WireGuard, inside the
# lab VM. Three machines on one wire, as in chapters 2 to 4: ira
# (192.0.2.1, pouch), raghav (192.0.2.2, the kernel's wg0) and manav
# (192.0.2.3); "reverse" swaps the two programs. From code/, as root:
#   sudo sh ch05-handshake/netns.sh first-light  # pouch writes first
#   sudo ip netns exec raghav wg show wg0        # the kernel's verdict
#   sudo sh ch05-handshake/netns.sh manav        # a copy of letter 1, again
#   sudo sh ch05-handshake/netns.sh no-mac1      # Raghav's quick fix
#   sudo sh ch05-handshake/netns.sh reverse      # the kernel writes first
#   sudo sh ch05-handshake/netns.sh timing       # 21 handshakes, timed
#   sudo sh ch05-handshake/netns.sh down         # remove everything
# (first-light is "up" and then "write"; vm.sh runs the two apart, to
# start its captures in between.)
# The two private keys are TEST KEYS made for the book (pouch genkey with
# POUCH_SEED=20261213, names ira and raghav), typed here in the open: never
# use them for anything real. pouch's ephemeral keys and indices come from
# the seeded source and its clock is fixed (POUCH_SEED, POUCH_NOW), so
# letter 1 is byte for byte the one in the chapter; REAL=1 uses the OS's
# randomness and the real clock instead. The kernel's side is always real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
LOGS=${LOGS:-/tmp/pouch-ch05}
IRA_KEY=eJL2xpN85AKNvFtiNQNXtQ3V4BwWmFvca0+6actgqHw=
IRA_PUB=CkrMVJkrRerZ1RM69xMMghQiwAQ7CVUVJ3q1Mht/mlk=
RAGHAV_KEY=GEQNFo8jSprYdyLNulAccKxsC/XYembQALCMwJpwBmY=
RAGHAV_PUB=2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
NS="ira raghav manav"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces and the kernel's wg0 need root)" >&2; exit 1; }
if [ -z "${REAL:-}" ]; then
  export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
fi

down() {
  pkill -f 'release/pouch (handshake|send)' 2>/dev/null || true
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
# up [reverse]: the three machines, and the kernel's wg0, which knows its
# own private key and one peer, by public key. Nothing else. Normally wg0
# is Raghav's box (raghav) and pouch is Ira's laptop; with "reverse" the
# two swap programs: the kernel runs on Ira's side with Ira's key, and
# pouch answers on Raghav's side with Raghav's.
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
  # pouch's key file, readable by root only.
  umask 077
  if [ "${1:-}" = reverse ]; then
    K=ira KEY=$RAGHAV_KEY WGKEY=$IRA_KEY PEER=$RAGHAV_PUB
  else
    K=raghav KEY=$IRA_KEY WGKEY=$RAGHAV_KEY PEER=$IRA_PUB
  fi
  printf '%s\n' "$KEY" >"$LOGS/pouch.key"
  # The referee: the kernel's own WireGuard. Its key comes in on stdin
  # (Ubuntu's AppArmor lets wg read keys only from /etc/wireguard/ or
  # stdin: research/lab-probe.md 2.3).
  echo "$K# ip link add wg0 type wireguard"
  ip -n "$K" link add wg0 type wireguard
  echo "$K# wg set wg0 listen-port 51820 private-key /dev/stdin peer $PEER"
  printf '%s\n' "$WGKEY" |
    ip netns exec "$K" wg set wg0 listen-port 51820 private-key /dev/stdin peer "$PEER"
  echo "$K# ip link set wg0 up"
  ip -n "$K" link set wg0 up
  # The kernel's own notes on letters it drops (dynamic debug).
  modprobe wireguard 2>/dev/null || true
  echo 'module wireguard +p' >/sys/kernel/debug/dynamic_debug/control 2>/dev/null || true
}
# ira_writes [FLAGS]: pouch in ira writes letter 1 to the kernel.
ira_writes() {
  echo "ira# pouch handshake --on 192.0.2.1:51820 --peer 192.0.2.2:51820 --key pouch.key --peer-key $RAGHAV_PUB $*"
  ip netns exec ira "$POUCH" handshake --on 192.0.2.1:51820 --peer 192.0.2.2:51820 \
    --key "$LOGS/pouch.key" --peer-key "$RAGHAV_PUB" --save "$LOGS/letter1.bin" "$@"
}
case ${1:-} in
  first-light) up; ira_writes ;;
  up) up ;;
  write) shift; ira_writes "$@" ;;
  up-reverse) up reverse ;;
  no-mac1) up; ira_writes --quick-fix-no-mac1 || true ;;
  timing) up; ira_writes --count 21 ;;
  manav)
    [ -s "$LOGS/letter1.bin" ] || { echo "netns.sh: run first-light first" >&2; exit 1; }
    echo "manav# pouch send --to 192.0.2.2:51820 --from-port 51820 --as Manav --file letter1.bin"
    ip netns exec manav "$POUCH" send --to 192.0.2.2:51820 --from-port 51820 --as Manav --file "$LOGS/letter1.bin"
    ;;
  reverse)
    [ "${2:-}" = keep ] || up reverse
    # This time Ira's side writes first, and Ira's side is the kernel. It
    # writes when it has a packet for Raghav: so wg0 learns where Raghav
    # is and his tunnel address, gets one of its own, and one ping goes in.
    echo "ira# wg set wg0 peer $RAGHAV_PUB endpoint 192.0.2.2:51820 allowed-ips 10.9.0.2/32"
    ip netns exec ira wg set wg0 peer "$RAGHAV_PUB" endpoint 192.0.2.2:51820 allowed-ips 10.9.0.2/32
    ip -n ira addr add 10.9.0.1/24 dev wg0
    echo "raghav# pouch handshake --listen --on 192.0.2.2:51820 --key pouch.key --peer-key $IRA_PUB"
    ip netns exec raghav "$POUCH" handshake --listen --on 192.0.2.2:51820 \
      --key "$LOGS/pouch.key" --peer-key "$IRA_PUB" >"$LOGS/reverse-pouch.txt" 2>&1 &
    sleep 0.3
    echo "ira# ping -c 1 -W 2 10.9.0.2"
    ip netns exec ira ping -c 1 -W 2 10.9.0.2 || true
    wait
    cat "$LOGS/reverse-pouch.txt"
    ;;
  down) down ;;
  *) echo "usage: sudo sh ch05-handshake/netns.sh first-light|manav|no-mac1|reverse|timing|up|write|up-reverse|down" >&2; exit 1 ;;
esac
