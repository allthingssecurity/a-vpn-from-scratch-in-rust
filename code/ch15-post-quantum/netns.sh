#!/bin/sh
# Chapter 15's runs inside the lab VM: the extra lock slot filled with a
# fresh ML-KEM secret, between pouch and pouch, and between pouch and the
# Linux kernel's WireGuard (with `pouch pq-psk` as its companion). Two
# machines on one wire, as in chapters 5 and 6: Ira (192.0.2.1) and
# Raghav (192.0.2.2), tunnel addresses 10.9.0.1 and 10.9.0.2. Ekta's log
# is a tcpdump capture of the wire. From code/, as root:
#   sudo sh ch15-post-quantum/netns.sh record plain   # chapter 14's pouch
#   sudo sh ch15-post-quantum/netns.sh record pq      # the slot filled
#   sudo sh ch15-post-quantum/netns.sh record quick-typed  # one key, typed
#   sudo sh ch15-post-quantum/netns.sh record quick-hash   # no KEM, hashed
#   sudo sh ch15-post-quantum/netns.sh kernel-ira     # Ira: the kernel
#   sudo sh ch15-post-quantum/netns.sh kernel-raghav  # Raghav: the kernel
#   sudo sh ch15-post-quantum/netns.sh down
# "record" runs every timer 12 times faster (a rekey every 10 s, so a
# post-quantum round about every 10 s) for 30 s, and then hands Ekta's
# recording and every private key to `pouch pretend-quantum` (Manav with a
# pretend quantum computer). The kernel runs use the real timers, 250 s:
# a round after the first handshake, then 100 s into each handshake.
# Namespaces are c15-* (P=... sets another prefix, so the two kernel runs
# can go side by side), never the names other chapters use.
# The private keys are chapter 5's TEST KEYS, typed here in the open:
# never for anything real. pouch's random source is seeded (POUCH_SEED);
# the kernel's side is always real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
P=${P:-c15-}
LOGS=${LOGS:-/tmp/pouch-ch15}/${P%-}
IRA_KEY=eJL2xpN85AKNvFtiNQNXtQ3V4BwWmFvca0+6actgqHw=
IRA_PUB=CkrMVJkrRerZ1RM69xMMghQiwAQ7CVUVJ3q1Mht/mlk=
RAGHAV_KEY=GEQNFo8jSprYdyLNulAccKxsC/XYembQALCMwJpwBmY=
RAGHAV_PUB=2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
NS="ira raghav"
W=${P}wire
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces and the kernel's wg0 need root)" >&2; exit 1; }
export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}

down() {
  for n in $NS; do
    ip netns pids "$P$n" 2>/dev/null | xargs -r kill 2>/dev/null || true
  done
  sleep 0.2
  for n in $NS; do ip link del "v-$P$n" 2>/dev/null || true; done
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; done
  ip link del "$W" 2>/dev/null || true
  sleep 0.3
}
machines() {
  [ -x "$POUCH" ] || { echo "netns.sh: build pouch first: cd code && cargo build --release" >&2; exit 1; }
  down
  rm -rf "$LOGS"; mkdir -p "$LOGS"
  ip link add "$W" type bridge
  ip link set "$W" up
  i=1
  for n in $NS; do
    ip netns add "$P$n"
    ip link add "v-$P$n" type veth peer name eth0 netns "$P$n"
    ip link set "v-$P$n" master "$W" up
    ip -n "$P$n" addr add "192.0.2.$i/24" dev eth0
    ip -n "$P$n" link set eth0 up
    ip -n "$P$n" link set lo up
    i=$((i + 1))
  done
  umask 077
  printf '%s\n' "$IRA_KEY" >"$LOGS/ira.key"
  printf '%s\n' "$RAGHAV_KEY" >"$LOGS/raghav.key"
  umask 022
  modprobe wireguard 2>/dev/null || true
  echo 'module wireguard +p' >/sys/kernel/debug/dynamic_debug/control 2>/dev/null || true
}
# card NS DEV ADDR MTU: wait for the device, give it its tunnel address.
card() {
  for _ in $(seq 1 30); do
    ip -n "$P$1" link show "$2" >/dev/null 2>&1 && break
    sleep 0.1
  done
  ip netns exec "$P$1" sysctl -q -w "net.ipv6.conf.$2.disable_ipv6=1"
  ip -n "$P$1" addr add "$3" dev "$2"
  ip -n "$P$1" link set "$2" mtu "$4" up
}
# pouch_up ME SECONDS [FLAGS]: pouch on that machine, in the background.
pouch_up() {
  me=$1 for=$2; shift 2
  if [ "$me" = ira ]; then
    echo "ira# pouch up --on 192.0.2.1:51820 --peer 192.0.2.2:51820 --key ira.key --peer-key $RAGHAV_PUB --name pouch0 --for $for $*"
    ip netns exec "${P}ira" "$POUCH" up --on 192.0.2.1:51820 --peer 192.0.2.2:51820 \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" --name pouch0 --for "$for" "$@" \
      >"$LOGS/ira.txt" 2>&1 &
    card ira pouch0 10.9.0.1/24 1420
  else
    echo "raghav# pouch up --on 192.0.2.2:51820 --key raghav.key --peer-key $IRA_PUB --name pouch0 --for $for $*"
    ip netns exec "${P}raghav" "$POUCH" up --on 192.0.2.2:51820 \
      --key "$LOGS/raghav.key" --peer-key "$IRA_PUB" --name pouch0 --for "$for" "$@" \
      >"$LOGS/raghav.txt" 2>&1 &
    card raghav pouch0 10.9.0.2/24 1420
  fi
}
# first_handshake: wait (at most 5 s) until Ira's pouch has its first keys.
# pouch drops a packet it has no keys for, so the pings start after this.
first_handshake() {
  for _ in $(seq 1 50); do
    grep -q "got: letter 2" "$LOGS/ira.txt" 2>/dev/null && return 0
    sleep 0.1
  done
}
# kernel ME: the kernel's wg0 on that machine (key on stdin: lab-probe 2.3).
kernel() {
  n=$1
  if [ "$n" = ira ]; then KEY=$IRA_KEY PEERPUB=$RAGHAV_PUB ADDR=10.9.0.1/24 OTHER=10.9.0.2/32 END="endpoint 192.0.2.2:51820"
  else KEY=$RAGHAV_KEY PEERPUB=$IRA_PUB ADDR=10.9.0.2/24 OTHER=10.9.0.1/32 END=; fi
  echo "$n# ip link add wg0 type wireguard"
  ip -n "$P$n" link add wg0 type wireguard
  echo "$n# wg set wg0 listen-port 51820 private-key /dev/stdin peer $PEERPUB $END allowed-ips $OTHER"
  # shellcheck disable=SC2086
  printf '%s\n' "$KEY" | ip netns exec "$P$n" wg set wg0 listen-port 51820 \
    private-key /dev/stdin peer "$PEERPUB" $END allowed-ips "$OTHER"
  card "$n" wg0 "$ADDR" 1420
}
PQ_IRA="--pq answer --pq-on 10.9.0.1:51821 --pq-peer 10.9.0.2:51821"
PQ_RAGHAV="--pq offer --pq-on 10.9.0.2:51821 --pq-peer 10.9.0.1:51821"
# A small inbox for the proof on the press's PC: UDP port 8081.
inbox() {
  ip netns exec "${P}raghav" python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(100):  # the tunnel address comes with pouch
    try:
        s.bind(("10.9.0.2", 8081))
        break
    except OSError:
        time.sleep(0.1)
while True:
    s.recvfrom(2048)' >/dev/null 2>&1 &
}
# say T TEXT: Ira's laptop sends TEXT to the inbox at T seconds.
say_at() {
  (sleep "$1"; ip netns exec "${P}ira" python3 -c '
import socket, sys
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(
    sys.argv[1].encode(), ("10.9.0.2", 8081))' "$2") &
}

record() {
  mode=$1
  machines
  echo "--- Ekta keeps every letter on the wire (tcpdump -w ekta.pcap)"
  tcpdump -i "$W" -n -w "$LOGS/ekta.pcap" udp port 51820 >/dev/null 2>&1 &
  TD=$!
  sleep 1
  FAST="--timers-divided-by 12"
  case $mode in
    plain) IF= RF= ;;
    pq) IF=$PQ_IRA RF=$PQ_RAGHAV ;;
    quick-hash) IF="$PQ_IRA --quick-fix-hash-forward" RF="$PQ_RAGHAV --quick-fix-hash-forward" ;;
    quick-typed)
      "$POUCH" genkey typed-psk >"$LOGS/typed.psk"
      echo "--- Raghav's quick fix: one key typed into both, once (pouch genkey typed-psk, a TEST key)"
      IF="--psk $LOGS/typed.psk" RF="--psk $LOGS/typed.psk" ;;
    *) echo "record plain|pq|quick-hash|quick-typed" >&2; exit 1 ;;
  esac
  inbox
  # shellcheck disable=SC2086
  pouch_up raghav 31 $FAST $RF --pretend-quantum "$LOGS/raghav-oracle.txt"
  # shellcheck disable=SC2086
  pouch_up ira 30 $FAST $IF --pretend-quantum "$LOGS/ira-oracle.txt"
  first_handshake
  ip netns exec "${P}ira" ping -q -i 1 -c 29 10.9.0.2 >"$LOGS/ping.txt" 2>&1 &
  say_at 3 "Revati's card, proof v7: gold on ivory, 300 copies"
  say_at 14 "Invoice 118 for Revati's cards: Rs 9,000, paid"
  say_at 25 "Proof v7, back page: her name in Devanagari"
  sleep 32
  kill $TD 2>/dev/null || true
  sleep 0.5
  echo "--- Raghav's pouch (lines about the post-quantum rounds and the handshakes)"
  grep -E "post-quantum|lock slot|quick fix|letter 1 \(|got: letter 2|letter 1 from" "$LOGS/raghav.txt" | head -30 || true
  echo "--- Ira's pouch"
  grep -E "post-quantum|lock slot|quick fix|sent letter 1|got: letter 2|letter 1 from" "$LOGS/ira.txt" | head -30 || true
  echo "--- Ekta saw (tcpdump -r ekta.pcap, the first 14 lines)"
  tcpdump -r "$LOGS/ekta.pcap" -n -tt 2>/dev/null | head -14 | sed 's/^[0-9.]* //'
  echo "--- every letter size in her recording, and how many"
  tcpdump -r "$LOGS/ekta.pcap" -n 2>/dev/null | sed -n 's/.*length \([0-9]*\)$/\1/p' | sort -n | uniq -c
  echo "--- Manav's pretend quantum computer: every private key on both sides"
  echo "manav\$ pouch pretend-quantum --record ekta.pcap --oracle ira-oracle.txt --oracle raghav-oracle.txt"
  "$POUCH" pretend-quantum --record "$LOGS/ekta.pcap" --oracle "$LOGS/ira-oracle.txt" --oracle "$LOGS/raghav-oracle.txt"
  if [ "$mode" = quick-typed ]; then
    echo "--- the typed key leaks (a photo of the paper, a copied config file)"
    echo "manav\$ pouch pretend-quantum --record ekta.pcap --oracle ira-oracle.txt --oracle raghav-oracle.txt --psk typed.psk"
    "$POUCH" pretend-quantum --record "$LOGS/ekta.pcap" --oracle "$LOGS/ira-oracle.txt" --oracle "$LOGS/raghav-oracle.txt" --psk "$LOGS/typed.psk"
  fi
  echo "--- the tally lines"
  grep -h "tally\|handshakes" "$LOGS/ira.txt" "$LOGS/raghav.txt" | tail -4 || true
  down
}

# companion ME ROLE: `pouch pq-psk` beside the kernel's wg0.
companion() {
  me=$1 role=$2 for=$3
  if [ "$me" = ira ]; then ON=10.9.0.1:51821 PEER=10.9.0.2:51821 PK=$RAGHAV_PUB
  else ON=10.9.0.2:51821 PEER=10.9.0.1:51821 PK=$IRA_PUB; fi
  echo "$me# pouch pq-psk --$role --wg wg0 --on $ON --peer $PEER --key $me.key --peer-key $PK --for $for"
  ip netns exec "$P$me" "$POUCH" pq-psk "--$role" --wg wg0 --on "$ON" --peer "$PEER" \
    --key "$LOGS/$me.key" --peer-key "$PK" --for "$for" >"$LOGS/companion.txt" 2>&1 &
}
show() {
  echo "--- at $1 s: $2# wg show wg0"
  ip netns exec "$P$2" wg show wg0 | sed -e 's/^/  /' -e '/private key/d'
}
kernel_run() {
  side=$1
  T=${T:-250}
  machines
  if [ "$side" = ira ]; then
    kernel ira
    companion ira answer "$T"
    # shellcheck disable=SC2086
    pouch_up raghav "$((T + 30))" $PQ_RAGHAV
    K=ira
  else
    kernel raghav
    companion raghav offer "$T"
    # shellcheck disable=SC2086
    pouch_up ira "$((T + 30))" $PQ_IRA
    first_handshake
    K=raghav
  fi
  echo "ira# ping -i 1 -c $T 10.9.0.2"
  ip netns exec "${P}ira" ping -i 1 -c "$T" 10.9.0.2 >"$LOGS/ping.txt" 2>&1 &
  PING=$!
  sleep 5; show 5 "$K"
  sleep 125; show 130 "$K"
  wait $PING || true
  show "$T" "$K"
  echo "--- the companion's log ($K, beside the kernel)"
  cat "$LOGS/companion.txt"
  echo "--- pouch's log (the post-quantum rounds and the handshakes)"
  O=raghav; [ "$side" = raghav ] && O=ira
  grep -E "post-quantum|lock slot|sent letter 1|got: letter 2|letter 1 from|refused" "$LOGS/$O.txt" || true
  echo "--- the pings"
  tail -3 "$LOGS/ping.txt"
  if [ "$side" = ira ]; then
    echo "--- a wrong key in the kernel's slot, and a fresh handshake (the peer removed and added again)"
    echo "ira# wg set wg0 peer $RAGHAV_PUB remove"
    ip netns exec "${P}ira" wg set wg0 peer "$RAGHAV_PUB" remove
    echo "ira# wg set wg0 peer $RAGHAV_PUB preshared-key /dev/stdin endpoint 192.0.2.2:51820 allowed-ips 10.9.0.2/32   (a key nobody agreed)"
    "$POUCH" genkey wrong-psk | ip netns exec "${P}ira" wg set wg0 peer "$RAGHAV_PUB" \
      preshared-key /dev/stdin endpoint 192.0.2.2:51820 allowed-ips 10.9.0.2/32
    # Only this check's lines: the log is read from here on, never cleared.
    MARK=$(dmesg | tail -n 1 | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p')   # a time, not a line count: the log is a ring
    SEEN=$(wc -l <"$LOGS/raghav.txt")
    echo "ira# ping -c 3 -W 2 10.9.0.2"
    ip netns exec "${P}ira" ping -c 3 -W 2 10.9.0.2 2>&1 | tail -2 || true
    echo "--- Raghav's pouch, still running, answers with round 3's key"
    tail -n +$((SEEN + 1)) "$LOGS/raghav.txt" | grep -E "letter 1 from|refused" | head -3 || true
    echo "--- the kernel's log (sudo dmesg | grep wg0)"
    dmesg | awk -v m="${MARK:-0}" '{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t); if (t + 0 > m + 0) print }' | grep wg0 | grep '192\.0\.2\.2:51820' | grep -i 'invalid\|handshake' |
      sed 's/^\[[ 0-9.]*\] //' | sort | uniq -c | head -5 || true
  fi
  down
}

case ${1:-} in
  record) record "${2:-pq}" ;;
  kernel-ira) kernel_run ira ;;
  kernel-raghav) kernel_run raghav ;;
  down) down ;;
  *) echo "usage: sudo sh ch15-post-quantum/netns.sh record plain|pq|quick-typed|quick-hash | kernel-ira | kernel-raghav | down" >&2; exit 1 ;;
esac
