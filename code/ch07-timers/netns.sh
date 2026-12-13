#!/bin/sh
# Chapter 7's runs inside the lab VM: pouch keeping time against the
# referees. Three machines on one wire, as in chapters 2 to 6: ira
# (192.0.2.1), raghav (192.0.2.2) and manav (192.0.2.3); inside the tunnel
# Ira's laptop is 10.9.0.1 and Raghav's PC 10.9.0.2. From code/, as root:
#   sudo sh ch07-timers/netns.sh long-kernel          # 200 s of pings, pouch (Ira) <-> the kernel
#   sudo sh ch07-timers/netns.sh long-kernel-reverse  # the kernel (Ira) <-> pouch (Raghav)
#   sudo sh ch07-timers/netns.sh long-wggo            # pouch (Ira) <-> wireguard-go
#   sudo sh ch07-timers/netns.sh long-wggo-reverse    # wireguard-go (Ira) <-> pouch
#   sudo sh ch07-timers/netns.sh wall                 # chapter 6's pouch, 200 s (POUCH=its binary)
#   sudo sh ch07-timers/netns.sh drop                 # Manav drops Ira's first 3 letters 1
#   sudo sh ch07-timers/netns.sh drop-kernel          # the same with the kernel writing letter 1
#   sudo sh ch07-timers/netns.sh giveup               # Manav drops them all (timers divided by 10)
#   sudo sh ch07-timers/netns.sh quiet                # one-way notes, keepalives on Ekta's wire
#   sudo sh ch07-timers/netns.sh clock                # a letter 1 from the year 2100 (CVE-2021-46873)
#   sudo sh ch07-timers/netns.sh thief [--quick-fix-keep-keys]   # timers divided by 10
#   sudo sh ch07-timers/netns.sh down
# The private keys are chapter 5's TEST KEYS, typed here in the open: never
# use them for anything real. pouch's randomness is seeded and the clock it
# writes into letter 1 starts at a fixed time (POUCH_SEED, POUCH_NOW); REAL=1
# uses the OS's randomness and the real clock. The referees are always real,
# and so are all timers unless a mode says it divides them.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
THIEF=${THIEF:-$HERE/../target/release/examples/ch07_thief}
WGGO=${WGGO:-$(ls /home/*/referees/wireguard-go/wireguard-go 2>/dev/null | head -1)}
LOGS=${LOGS:-/tmp/pouch-ch07}
IRA_KEY=eJL2xpN85AKNvFtiNQNXtQ3V4BwWmFvca0+6actgqHw=
IRA_PUB=CkrMVJkrRerZ1RM69xMMghQiwAQ7CVUVJ3q1Mht/mlk=
RAGHAV_KEY=GEQNFo8jSprYdyLNulAccKxsC/XYembQALCMwJpwBmY=
RAGHAV_PUB=2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
NS="ira raghav manav"
# The machines' namespaces carry a chapter prefix (c7-ira, ...), the bridge
# is wire7 and wireguard-go's interface wg7, and pouch runs from a copy
# under $LOGS: another reader's lab in the same VM (other chapters use the
# plain names, wg0 and pkill patterns on target/release/pouch) is never
# touched by this script, and does not touch it.
P=c7-
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces, TUN devices and the referees need root)" >&2; exit 1; }
if [ -z "${REAL:-}" ]; then
  export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
fi

down() {
  # only what runs inside our own machines
  for n in $NS; do
    pids=$(ip netns pids "$P$n" 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  sleep 0.2
  rm -f /var/run/wireguard/wg7.sock
  for n in $NS; do ip link del "v7-$n" 2>/dev/null || true; done
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; done
  ip link del wire7 2>/dev/null || true
  for _ in $(seq 1 20); do
    gone=1
    for n in $NS; do ip link show "v7-$n" >/dev/null 2>&1 && gone=; done
    ip link show wire7 >/dev/null 2>&1 && gone=
    [ -n "$gone" ] && break
    sleep 0.1
  done
}
machines() {
  [ -x "$POUCH" ] || { echo "netns.sh: build pouch first: cd code && cargo build --release" >&2; exit 1; }
  down
  mkdir -p "$LOGS/bin"
  if [ "$POUCH" != "$LOGS/bin/pouch" ]; then
    cp "$POUCH" "$LOGS/bin/pouch"
    POUCH=$LOGS/bin/pouch
  fi
  ip link add wire7 type bridge
  ip link set wire7 up
  i=1
  for n in $NS; do
    ip netns add "$P$n"
    ip link add "v7-$n" type veth peer name eth0 netns "$P$n"
    ip link set "v7-$n" master wire7 up
    ip -n "$P$n" addr add "192.0.2.$i/24" dev eth0
    ip -n "$P$n" link set eth0 up
    ip -n "$P$n" link set lo up
    i=$((i + 1))
  done
  umask 077
  printf '%s\n' "$IRA_KEY" >"$LOGS/ira.key"
  printf '%s\n' "$RAGHAV_KEY" >"$LOGS/raghav.key"
  umask 022
  # Load the module first: switching on its debug lines before it is
  # loaded does nothing, and the first run after a boot would log nothing.
  modprobe wireguard 2>/dev/null || true
  echo 'module wireguard +p' >/sys/kernel/debug/dynamic_debug/control 2>/dev/null || true
}
card() { # card NS DEV ADDR MTU
  for _ in $(seq 1 30); do
    ip -n "$P$1" link show "$2" >/dev/null 2>&1 && break
    sleep 0.1
  done
  ip netns exec "$P$1" sysctl -q -w "net.ipv6.conf.$2.disable_ipv6=1"
  ip -n "$P$1" addr add "$3" dev "$2"
  ip -n "$P$1" link set "$2" mtu "$4" up
}
# pouch_up ira|raghav [FLAGS]: pouch on that machine, in the background,
# for FOR seconds; its log goes to $LOGS/pouch.txt.
pouch_up() {
  me=$1; shift
  if [ "$me" = ira ]; then
    echo "ira# pouch up --on 192.0.2.1:51820 --peer ${PEER:-192.0.2.2:51820} --key ira.key --peer-key $RAGHAV_PUB --name pouch0 --for $FOR $*"
    ip netns exec ${P}ira "$POUCH" up --on 192.0.2.1:51820 --peer "${PEER:-192.0.2.2:51820}" \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" --name pouch0 --for "$FOR" "$@" \
      >"$LOGS/pouch.txt" 2>&1 &
    PPID_POUCH=$!
    card ira pouch0 10.9.0.1/24 1440
  else
    echo "raghav# pouch up --on 192.0.2.2:51820 --key raghav.key --peer-key $IRA_PUB --name pouch0 --for $FOR $*"
    ip netns exec ${P}raghav "$POUCH" up --on 192.0.2.2:51820 \
      --key "$LOGS/raghav.key" --peer-key "$IRA_PUB" --name pouch0 --for "$FOR" "$@" \
      >"$LOGS/pouch.txt" 2>&1 &
    PPID_POUCH=$!
    card raghav pouch0 10.9.0.2/24 1440
  fi
}
# referee kernel|wggo ira|raghav: the other side, with its key on stdin
# (lab-probe 2.3) and pouch's public key as its one peer.
referee() {
  impl=$1 n=$2
  if [ "$n" = ira ]; then KEY=$IRA_KEY PEERPUB=$RAGHAV_PUB ADDR=10.9.0.1/24 OTHER=10.9.0.2/32
  else KEY=$RAGHAV_KEY PEERPUB=$IRA_PUB ADDR=10.9.0.2/24 OTHER=10.9.0.1/32; fi
  if [ "$impl" = kernel ]; then
    WG=wg0
    echo "$n# ip link add wg0 type wireguard"
    ip -n "$P$n" link add wg0 type wireguard
  else
    WG=wg7
    [ -x "$WGGO" ] || { echo "netns.sh: no wireguard-go: sh code/lab/setup.sh wggo, from the Mac" >&2; exit 1; }
    echo "$n# wireguard-go -f wg7"
    ip netns exec "$P$n" env LOG_LEVEL=error "$WGGO" -f wg7 >"$LOGS/wggo.txt" 2>&1 &
    for _ in $(seq 1 50); do [ -S /var/run/wireguard/wg7.sock ] && break; sleep 0.1; done
  fi
  ENDPOINT=
  [ -n "${REF_ENDPOINT:-}" ] && ENDPOINT="endpoint $REF_ENDPOINT"
  echo "$n# wg set $WG listen-port 51820 private-key /dev/stdin peer $PEERPUB $ENDPOINT allowed-ips $OTHER"
  # shellcheck disable=SC2086
  printf '%s\n' "$KEY" | ip netns exec "$P$n" wg set $WG listen-port 51820 \
    private-key /dev/stdin peer "$PEERPUB" $ENDPOINT allowed-ips "$OTHER"
  card "$n" $WG "$ADDR" 1420
}
stop_ekta() { [ -n "${EKTA:-}" ] && kill "$EKTA" 2>/dev/null; sleep 0.3; }
# Ekta's log: every letter on Ira's cable, to a capture file.
ekta_log() { # ekta_log FILE [-w]
  ip netns exec ${P}ira tcpdump -i eth0 -n -tt "$@" udp port 51820 >/dev/null 2>&1 &
  EKTA=$!
  sleep 0.5
}
pouch_log() {
  echo "--- pouch's log (it stops by itself after $FOR s)"
  wait "$PPID_POUCH" 2>/dev/null || true
  cat "$LOGS/pouch.txt"
}
# 200 s of pings, five a second, with the referee's latest handshake
# looked at three times on the way.
long() { # long REFEREE-NS
  ref=$1 from=ira to=10.9.0.2
  ( for at in 60 125 190; do
      sleep $((at - ${last:-0})); last=$at
      echo "at $at s, $ref# wg show $WG | grep 'latest handshake'"
      ip netns exec "$P$ref" wg show $WG | grep 'latest handshake' || echo "  (none)"
    done ) >"$LOGS/sampler.txt" 2>&1 &
  SAMPLER=$!
  echo "$from# ping -D -O -i 0.2 -c 1000 $to"
  ip netns exec "$P$from" ping -D -O -i 0.2 -c 1000 "$to" >"$LOGS/ping.txt" 2>&1 || true
  # the first ping's time is 0 s; every ping with no answer, and when
  awk -F'[][]' '/^\[/ { if (!t0) t0 = $2; t = $2 - t0
      if (/bytes from/) ok++
      else if (/no answer/) { no++; if (no <= 5) printf "no answer at %.1f s:%s\n", t, $3 } }
    END { printf "answers: %d, unanswered: %d\n", ok, no }' "$LOGS/ping.txt"
  tail -n 2 "$LOGS/ping.txt"
  wait "$SAMPLER"
  cat "$LOGS/sampler.txt"
}
case ${1:-} in
  long-kernel | long-wggo)
    impl=${1#long-}
    FOR=${FOR:-215}
    machines
    referee "$impl" raghav
    ekta_log -w "$LOGS/ekta-long.pcap"
    pouch_up ira --dump-keys "$LOGS/laptop-keys.txt"
    sleep 0.5
    long raghav
    stop_ekta
    pouch_log
    ;;
  long-kernel-reverse | long-wggo-reverse)
    impl=${1#long-}; impl=${impl%-reverse}
    FOR=${FOR:-215}
    machines
    pouch_up raghav
    REF_ENDPOINT=192.0.2.2:51820 referee "$impl" ira
    long ira
    pouch_log
    ;;
  wall)
    # Chapter 6's pouch (POUCH= its binary) against the kernel, 200 s.
    FOR=${FOR:-205}
    machines
    referee kernel raghav
    echo "ira# pouch up --on 192.0.2.1:51820 --peer 192.0.2.2:51820 --key ira.key --peer-key $RAGHAV_PUB --name pouch0 --for $FOR   (pouch $("$POUCH" --version | cut -d' ' -f2))"
    ip netns exec ${P}ira "$POUCH" up --on 192.0.2.1:51820 --peer 192.0.2.2:51820 \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" --name pouch0 --for "$FOR" \
      >"$LOGS/pouch.txt" 2>&1 &
    PPID_POUCH=$!
    card ira pouch0 10.9.0.1/24 1440
    sleep 0.5
    echo "ira# ping -D -O -i 0.5 -c 400 10.9.0.2"
    ip netns exec ${P}ira ping -D -O -i 0.5 -c 400 10.9.0.2 >"$LOGS/ping.txt" 2>&1 || true
    # the first ping's time is 0 s; the last answer, and the first silence
    awk -F'[][]' '/^\[/ { if (!t0) t0 = $2; t = $2 - t0
        if (/bytes from/) { ok++; last = t; seq_ok = $3 }
        else if (/no answer/ && !first) { first = t; seq_no = $3 } }
      END { printf "answers: %d; the last at %.1f s:%s\nthe first unanswered at %.1f s:%s\n", ok, last, seq_ok, first, seq_no }' "$LOGS/ping.txt"
    tail -n 2 "$LOGS/ping.txt"
    echo "raghav# wg show wg0 | grep -E 'latest handshake|transfer'"
    ip netns exec ${P}raghav wg show wg0 | grep -E 'latest handshake|transfer'
    pouch_log
    ;;
  drop)
    FOR=${FOR:-25}
    machines
    referee kernel raghav
    echo "manav# pouch tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 --drop-hellos 3"
    ip netns exec ${P}manav "$POUCH" tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 \
      --drop-hellos 3 >"$LOGS/manav.txt" 2>&1 &
    sleep 0.3
    PEER=192.0.2.3:51820 pouch_up ira
    echo "ira# ping -c 20 -i 1 10.9.0.2"
    ip netns exec ${P}ira ping -c 20 -i 1 10.9.0.2 | tail -n 2
    echo "--- Manav's log"
    grep -v 'passed on' "$LOGS/manav.txt" || true
    echo "raghav# wg show wg0 | grep 'latest handshake'"
    ip netns exec ${P}raghav wg show wg0 | grep 'latest handshake' || true
    pouch_log
    ;;
  drop-kernel)
    FOR=${FOR:-25}
    machines
    pouch_up raghav
    echo "manav# pouch tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 --drop-hellos 3"
    ip netns exec ${P}manav "$POUCH" tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 \
      --drop-hellos 3 >"$LOGS/manav.txt" 2>&1 &
    REF_ENDPOINT=192.0.2.3:51820 referee kernel ira
    echo "ira# ping -c 20 -i 1 10.9.0.2"
    ip netns exec ${P}ira ping -c 20 -i 1 10.9.0.2 | tail -n 2
    echo "--- Manav's log"
    grep -v 'passed on' "$LOGS/manav.txt" || true
    pouch_log
    ;;
  giveup)
    FOR=${FOR:-14}
    machines
    referee kernel raghav
    echo "manav# pouch tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 --drop-hellos 1000"
    ip netns exec ${P}manav "$POUCH" tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 \
      --drop-hellos 1000 >"$LOGS/manav.txt" 2>&1 &
    sleep 0.3
    PEER=192.0.2.3:51820 pouch_up ira --timers-divided-by 10
    sleep 12
    echo "ira# ping -c 1 -W 1 10.9.0.2   (at 12 s)"
    ip netns exec ${P}ira ping -c 1 -W 1 10.9.0.2 | tail -n 2 || true
    pouch_log
    ;;
  quiet)
    FOR=${FOR:-45}
    machines
    referee kernel raghav
    ip netns exec ${P}ira tcpdump -i eth0 -n -tt udp port 51820 >"$LOGS/ekta-quiet.txt" 2>/dev/null &
    EKTA=$!
    sleep 0.5
    pouch_up ira
    ip netns exec ${P}raghav "$POUCH" listen --on 10.9.0.2:9000 --count 1 >"$LOGS/raghav-listen.txt" 2>&1 &
    ip netns exec ${P}ira "$POUCH" listen --on 10.9.0.1:9000 --count 1 >"$LOGS/ira-listen.txt" 2>&1 &
    sleep 2
    echo "ira# pouch send --to 10.9.0.2:9000 'print 500 cards'    (at 2 s; nobody answers)"
    ip netns exec ${P}ira "$POUCH" send --to 10.9.0.2:9000 'print 500 cards' >/dev/null
    sleep 13
    echo "raghav# pouch send --to 10.9.0.1:9000 --from-port 7701 'proof v7 ready'    (at 15 s; nobody answers)"
    ip netns exec ${P}raghav "$POUCH" send --to 10.9.0.1:9000 --from-port 7701 'proof v7 ready' >/dev/null
    sleep 28
    stop_ekta
    sleep 0.3
    echo "--- Ekta's log (tcpdump on Ira's cable)"
    cat "$LOGS/ekta-quiet.txt"
    pouch_log
    ;;
  clock)
    FOR=${FOR:-28}
    machines
    referee kernel raghav
    echo "ira# POUCH_NOW=4102444800 pouch handshake --on 192.0.2.1:51820 --peer 192.0.2.3:51820 --key ira.key --peer-key $RAGHAV_PUB --save far.bin   (Ira's clock pushed to 2100)"
    ip netns exec ${P}ira env POUCH_NOW=4102444800 "$POUCH" handshake --on 192.0.2.1:51820 \
      --peer 192.0.2.3:51820 --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" \
      --save "$LOGS/far.bin" 2>&1 | grep -E 'clock|no answer' || true
    echo "--- the kernel as Raghav"
    echo "manav# pouch send --to 192.0.2.2:51820 --from-port 51820 --as Manav --file far.bin"
    ip netns exec ${P}manav "$POUCH" send --to 192.0.2.2:51820 --from-port 51820 --as Manav --file "$LOGS/far.bin"
    sleep 0.5
    pouch_up ira
    sleep 1
    echo "ira# ping -c 3 -W 1 10.9.0.2"
    ip netns exec ${P}ira ping -c 3 -W 1 10.9.0.2 | tail -n 2 || true
    sleep 8
    echo "raghav# wg set wg0 peer $IRA_PUB remove; wg set wg0 peer $IRA_PUB allowed-ips 10.9.0.1/32   (at about 12 s)"
    ip netns exec ${P}raghav wg set wg0 peer "$IRA_PUB" remove
    ip netns exec ${P}raghav wg set wg0 peer "$IRA_PUB" allowed-ips 10.9.0.1/32
    sleep 7
    echo "ira# ping -c 3 -W 1 10.9.0.2"
    ip netns exec ${P}ira ping -c 3 -W 1 10.9.0.2 | tail -n 2 || true
    echo "raghav# wg show wg0 | grep 'latest handshake'"
    ip netns exec ${P}raghav wg show wg0 | grep 'latest handshake' || true
    pouch_log
    echo "--- pouch as Raghav"
    FOR=12
    machines
    pouch_up raghav
    sleep 0.3
    echo "manav# pouch send --to 192.0.2.2:51820 --from-port 51820 --as Manav --file far.bin"
    ip netns exec ${P}manav "$POUCH" send --to 192.0.2.2:51820 --from-port 51820 --as Manav --file "$LOGS/far.bin"
    sleep 0.5
    PPID_RAGHAV=$PPID_POUCH; mv "$LOGS/pouch.txt" "$LOGS/pouch-raghav.txt" 2>/dev/null || true
    FOR=10 pouch_up ira >/dev/null
    sleep 1
    echo "ira# ping -c 3 -W 1 10.9.0.2"
    ip netns exec ${P}ira ping -c 3 -W 1 10.9.0.2 | tail -n 2 || true
    wait "$PPID_RAGHAV" 2>/dev/null || true
    echo "--- pouch's log, Raghav's side"
    cat "$LOGS/pouch-raghav.txt"
    ;;
  thief)
    shift
    FOR=${FOR:-30}
    machines
    referee kernel raghav
    ekta_log -w "$LOGS/ekta-thief.pcap"
    pouch_up ira --timers-divided-by 10 --dump-keys "$LOGS/thief-keys.txt" "$@"
    sleep 0.5
    echo "ira# ping -q -i 0.2 -c 145 10.9.0.2"
    ip netns exec ${P}ira ping -q -i 0.2 -c 145 10.9.0.2 | tail -n 2
    wait "$PPID_POUCH" 2>/dev/null || true
    stop_ekta
    sleep 0.3
    grep -E 'letter 2|wiped|quick fix|keys still held|tally' "$LOGS/pouch.txt"
    echo "manav# ch07_thief thief-keys.txt ekta-thief.pcap"
    "$THIEF" "$LOGS/thief-keys.txt" "$LOGS/ekta-thief.pcap"
    ;;
  down) down ;;
  *) echo "usage: sudo sh ch07-timers/netns.sh long-kernel|long-kernel-reverse|long-wggo|long-wggo-reverse|wall|drop|drop-kernel|giveup|quiet|clock|thief [--quick-fix-keep-keys]|down" >&2; exit 1 ;;
esac
