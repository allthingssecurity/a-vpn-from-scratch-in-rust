#!/bin/sh
# Chapter 8's runs inside the lab VM: a flood of letters 1, and cookies.
# Three machines on one wire, as in chapters 2 to 7: ira (192.0.2.1),
# raghav (192.0.2.2) and manav (192.0.2.3); inside the tunnel Ira's laptop
# is 10.9.0.1 and Raghav's PC 10.9.0.2. Manav also has a TUN card,
# flood8, through which he posts letters 1 from made-up addresses in
# 203.0.113.0/24; Raghav's machine sends anything for 203.0.113.0/24 back
# to Manav, so the replies land on flood8 too. From code/, as root:
#   sudo sh ch08-cookies/netns.sh wall               # chapter 7's pouch under the flood (POUCH=its binary)
#   sudo sh ch08-cookies/netns.sh flood [FLAGS]      # pouch 0.8 under the flood; FLAGS go to Raghav's
#                                                    #   pouch: --no-cookies, --quick-fix-rate-limit
#   sudo sh ch08-cookies/netns.sh kernel             # the flood at the kernel's WireGuard; pouch is Ira
#   sudo sh ch08-cookies/netns.sh kernel-reverse     # the kernel is Ira; the flood at pouch
#   sudo sh ch08-cookies/netns.sh steal [--quick-fix-cookie-ip-only]   # Manav takes Ira's cookie
#   sudo sh ch08-cookies/netns.sh move               # Ira's address changes; pouch is Raghav
#   sudo sh ch08-cookies/netns.sh move-kernel        # the same, the kernel is Raghav
#   sudo sh ch08-cookies/netns.sh down
# RATE (letters 1 a second, default 100000) and SECS (default 20) set the
# flood; FROM=192.0.2.1 makes every letter of it come from Ira's address. The private keys are chapter 5's TEST KEYS, typed here in the
# open: never use them for anything real. pouch's randomness is seeded and
# the clock it writes into letter 1 starts at a fixed time (POUCH_SEED,
# POUCH_NOW); REAL=1 uses the OS's randomness and the real clock.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
EX=${EX:-$HERE/../target/release/examples}
LOGS=${LOGS:-/tmp/pouch-ch08}
RATE=${RATE:-100000}
SECS=${SECS:-20}
IRA_KEY=eJL2xpN85AKNvFtiNQNXtQ3V4BwWmFvca0+6actgqHw=
IRA_PUB=CkrMVJkrRerZ1RM69xMMghQiwAQ7CVUVJ3q1Mht/mlk=
RAGHAV_KEY=GEQNFo8jSprYdyLNulAccKxsC/XYembQALCMwJpwBmY=
RAGHAV_PUB=2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
NS="ira raghav manav"
# Names nobody else picks (the shared-VM lesson of chapter 7): namespaces
# c8-ira, c8-raghav, c8-manav, the bridge wire8, cables v8-*, and pouch
# and the flood tool run from copies under $LOGS.
P=c8-
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces, TUN devices and the referees need root)" >&2; exit 1; }
if [ -z "${REAL:-}" ]; then
  export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
fi

down() {
  for n in $NS; do
    pids=$(ip netns pids "$P$n" 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  sleep 0.3
  for n in $NS; do ip link del "v8-$n" 2>/dev/null || true; done
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; done
  ip link del wire8 2>/dev/null || true
  for _ in $(seq 1 20); do
    gone=1
    for n in $NS; do ip link show "v8-$n" >/dev/null 2>&1 && gone=; done
    ip link show wire8 >/dev/null 2>&1 && gone=
    [ -n "$gone" ] && break
    sleep 0.1
  done
}
machines() {
  [ -x "$POUCH" ] || { echo "netns.sh: build pouch first: cd code && cargo build --release --bins --examples" >&2; exit 1; }
  down
  mkdir -p "$LOGS/bin"
  if [ "$POUCH" != "$LOGS/bin/pouch" ]; then cp "$POUCH" "$LOGS/bin/pouch"; POUCH=$LOGS/bin/pouch; fi
  for x in ch08_flood ch08_steal; do cp "$EX/$x" "$LOGS/bin/$x"; done
  ip link add wire8 type bridge
  ip link set wire8 up
  i=1
  for n in $NS; do
    ip netns add "$P$n"
    ip link add "v8-$n" type veth peer name eth0 netns "$P$n"
    ip link set "v8-$n" master wire8 up
    ip -n "$P$n" addr add "192.0.2.$i/24" dev eth0
    ip -n "$P$n" link set eth0 up
    ip -n "$P$n" link set lo up
    i=$((i + 1))
  done
  # the made-up addresses live behind Manav
  ip -n ${P}raghav route add 203.0.113.0/24 via 192.0.2.3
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
# pouch_up ira|raghav LOGNAME [FLAGS]
pouch_up() {
  me=$1 log=$2; shift 2
  if [ "$me" = ira ]; then
    echo "ira# pouch up --on ${IRA_ON:-192.0.2.1:51820} --peer 192.0.2.2:51820 --key ira.key --peer-key $RAGHAV_PUB --name pouch0 --for $FOR $*"
    ip netns exec ${P}ira "$POUCH" up --on "${IRA_ON:-192.0.2.1:51820}" --peer 192.0.2.2:51820 \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" --name pouch0 --for "$FOR" "$@" \
      >"$LOGS/$log" 2>&1 &
    IRA_PID=$!
    card ira pouch0 10.9.0.1/24 1440
  else
    echo "raghav# pouch up --on 192.0.2.2:51820 --key raghav.key --peer-key $IRA_PUB --name pouch0 --for $FOR $*"
    ip netns exec ${P}raghav "$POUCH" up --on 192.0.2.2:51820 \
      --key "$LOGS/raghav.key" --peer-key "$IRA_PUB" --name pouch0 --for "$FOR" "$@" \
      >"$LOGS/$log" 2>&1 &
    RAGHAV_PID=$!
    card raghav pouch0 10.9.0.2/24 1440
  fi
}
kernel_wg() { # kernel_wg ira|raghav: the kernel's WireGuard on that machine
  n=$1
  if [ "$n" = ira ]; then KEY=$IRA_KEY PEERPUB=$RAGHAV_PUB ADDR=10.9.0.1/24 OTHER=10.9.0.2/32 EP="endpoint 192.0.2.2:51820"
  else KEY=$RAGHAV_KEY PEERPUB=$IRA_PUB ADDR=10.9.0.2/24 OTHER=10.9.0.1/32 EP=; fi
  echo "$n# ip link add wg0 type wireguard"
  ip -n "$P$n" link add wg0 type wireguard
  echo "$n# wg set wg0 listen-port 51820 private-key /dev/stdin peer $PEERPUB $EP allowed-ips $OTHER"
  # shellcheck disable=SC2086
  printf '%s\n' "$KEY" | ip netns exec "$P$n" wg set wg0 listen-port 51820 \
    private-key /dev/stdin peer "$PEERPUB" $EP allowed-ips "$OTHER"
  card "$n" wg0 "$ADDR" 1420
}
flood() { # Manav's flood at Raghav's 192.0.2.2:51820, in the background
  AS=
  [ -n "${FROM:-}" ] && AS="--from-ip $FROM"
  echo "manav# ch08_flood --tun flood8 --to 192.0.2.2:51820 --peer-key $RAGHAV_PUB --rate $RATE --for $SECS $AS"
  ip netns exec ${P}manav sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
  # shellcheck disable=SC2086
  ip netns exec ${P}manav "$LOGS/bin/ch08_flood" --tun flood8 --to 192.0.2.2:51820 \
    --peer-key "$RAGHAV_PUB" --rate "$RATE" --for "$SECS" $AS >"$LOGS/manav.txt" 2>&1 &
  FLOOD_PID=$!
  for _ in $(seq 1 30); do ip -n ${P}manav link show flood8 >/dev/null 2>&1 && break; sleep 0.05; done
  ip netns exec ${P}manav sysctl -q -w net.ipv4.conf.flood8.rp_filter=0
  ip -n ${P}manav link set flood8 up
  ip -n ${P}manav route add 203.0.113.0/24 dev flood8
}
vm_busy() { awk '/^cpu / { print $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8+$9 }' /proc/stat; }
ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat" 2>/dev/null || echo 0; }
pid_of() { # the pouch process inside a machine
  for p in $(ip netns pids "$P$1"); do
    [ "$(cat /proc/$p/comm 2>/dev/null)" = pouch ] && echo "$p" && return
  done
}
# measure SECONDS [PID]: how busy Raghav's pouch and the whole VM were
measure() {
  b0=$(vm_busy); p0=$( [ -n "${2:-}" ] && ticks "$2" || echo 0)
  sleep "$1"
  b1=$(vm_busy); p1=$( [ -n "${2:-}" ] && ticks "$2" || echo 0)
  hz=$(getconf CLK_TCK)
  if [ -n "${2:-}" ]; then
    echo "Raghav's pouch over those $1 s: $(echo "$p0 $p1 $hz $1" | awk '{ printf "%.0f", ($2 - $1) / $3 / $4 * 100 }')% of one processor"
  fi
  echo "the lab VM over those $1 s: $(echo "$b0 $b1" | awk '{ printf "%.0f", ($3 - $1) / ($4 - $2) * 100 }')% busy (both processors)"
}
# Ira pings once a second for 16 s while the flood runs; how did she do?
ira_pings() {
  echo "ira# ping -c 16 -i 1 -W 1 10.9.0.2   (from 3 s into the flood)"
  ip netns exec ${P}ira ping -c 16 -i 1 -W 1 10.9.0.2 >"$LOGS/ping.txt" 2>&1 || true
}
ping_summary() {
  grep -c 'bytes from' "$LOGS/ping.txt" | sed 's/^/answered: /'
  grep 'bytes from' "$LOGS/ping.txt" | head -1 | sed 's/^/first answer: /' || true
  tail -n 2 "$LOGS/ping.txt" | head -1
}
# one flood run: Raghav (pouch, POUCH as given), Ira (pouch 0.8), Manav
flood_run() {
  FOR=$((SECS + 6))
  machines
  pouch_up raghav raghav.txt "$@"
  sleep 0.5
  flood
  sleep 2
  IRA_POUCH=$POUCH; POUCH=${IRA_POUCH08:-$POUCH}
  FOR=18 pouch_up ira ira.txt
  POUCH=$IRA_POUCH
  sleep 1
  ira_pings &
  PINGS=$!
  measure 15 "$(pid_of raghav)"
  wait "$PINGS" || true
  wait "$FLOOD_PID" 2>/dev/null || true
  wait "$IRA_PID" 2>/dev/null || true
  wait "$RAGHAV_PID" 2>/dev/null || true
  ping_summary
  echo "--- Manav's flood"
  cat "$LOGS/manav.txt"
  echo "--- Ira's pouch"
  grep -E 'letter 1|letter 2|cookie|tally' "$LOGS/ira.txt" || true
  echo "--- Raghav's pouch"
}

case ${1:-} in
  wall)
    # chapter 7's pouch on both sides (POUCH= its binary)
    POUCH=${POUCH}
    IRA_POUCH08=
    flood_run
    head -n 1 "$LOGS/raghav.txt"
    echo "lines 'Raghav refused ... the sealed static key does not open': $(grep -c 'sealed static key does not open' "$LOGS/raghav.txt" || true)"
    grep -E 'letter 1 from 192.0.2.1|tally' "$LOGS/raghav.txt" || true
    ;;
  flood)
    shift
    flood_run "$@"
    cat "$LOGS/raghav.txt"
    ;;
  kernel)
    FOR=$((SECS + 6))
    machines
    kernel_wg raghav
    ip netns exec ${P}ira tcpdump -i eth0 -n -tt udp port 51820 >"$LOGS/ekta.txt" 2>/dev/null &
    EKTA=$!
    sleep 0.5
    flood
    sleep 2
    FOR=18 pouch_up ira ira.txt
    sleep 1
    ira_pings &
    PINGS=$!
    measure 15
    wait "$PINGS" || true
    wait "$FLOOD_PID" 2>/dev/null || true
    wait "$IRA_PID" 2>/dev/null || true
    kill "$EKTA" 2>/dev/null || true
    ping_summary
    echo "raghav# wg show wg0 | grep -E 'latest handshake|transfer'"
    ip netns exec ${P}raghav wg show wg0 | grep -E 'latest handshake|transfer' || true
    echo "--- Manav's flood"
    cat "$LOGS/manav.txt"
    echo "--- Ekta's log (tcpdump on Ira's cable), the first 8 lines"
    head -n 8 "$LOGS/ekta.txt"
    echo "--- Ira's pouch"
    grep -E 'letter 1|letter 2|cookie|tally' "$LOGS/ira.txt" || true
    ;;
  kernel-reverse)
    FOR=$((SECS + 6))
    machines
    pouch_up raghav raghav.txt
    sleep 0.5
    flood
    sleep 2
    kernel_wg ira
    sleep 1
    ira_pings &
    PINGS=$!
    measure 15 "$(pid_of raghav)"
    wait "$PINGS" || true
    wait "$FLOOD_PID" 2>/dev/null || true
    wait "$RAGHAV_PID" 2>/dev/null || true
    ping_summary
    echo "ira# wg show wg0 | grep -E 'latest handshake|transfer'"
    ip netns exec ${P}ira wg show wg0 | grep -E 'latest handshake|transfer' || true
    echo "--- Manav's flood"
    cat "$LOGS/manav.txt"
    echo "--- Raghav's pouch"
    cat "$LOGS/raghav.txt"
    ;;
  steal)
    shift
    FOR=16
    machines
    ip netns exec ${P}ira tcpdump -i eth0 -n -tt -w "$LOGS/ekta-steal.pcap" udp port 51820 2>/dev/null &
    EKTA=$!
    sleep 0.5
    pouch_up raghav raghav.txt --load-limit 0 "$@"
    sleep 0.3
    FOR=15 pouch_up ira ira.txt
    sleep 7
    echo "ira# ping -c 2 10.9.0.2   (at 7 s)"
    ip netns exec ${P}ira ping -c 2 10.9.0.2 | tail -n 2 | head -1 || true
    kill "$EKTA" 2>/dev/null || true
    sleep 0.3
    echo "--- Ekta's log (tcpdump -r on her capture)"
    tcpdump -n -tt -r "$LOGS/ekta-steal.pcap" 2>/dev/null | head -n 6
    echo "manav# ch08_steal ekta-steal.pcap --peer-key $RAGHAV_PUB --send-from 192.0.2.3:51820 --to 192.0.2.2:51820"
    ip netns exec ${P}manav "$LOGS/bin/ch08_steal" "$LOGS/ekta-steal.pcap" --peer-key "$RAGHAV_PUB" \
      --send-from 192.0.2.3:51820 --to 192.0.2.2:51820
    echo "manav@ira# ch08_steal ekta-steal.pcap --peer-key $RAGHAV_PUB --send-from 192.0.2.1:40000 --to 192.0.2.2:51820   (Ira's address, another port)"
    ip netns exec ${P}ira "$LOGS/bin/ch08_steal" "$LOGS/ekta-steal.pcap" --peer-key "$RAGHAV_PUB" \
      --send-from 192.0.2.1:40000 --to 192.0.2.2:51820
    wait "$RAGHAV_PID" 2>/dev/null || true
    echo "--- Ira's pouch"
    grep -E 'letter 1|letter 2|cookie' "$LOGS/ira.txt" || true
    echo "--- Raghav's pouch"
    cat "$LOGS/raghav.txt"
    ;;
  move | move-kernel)
    FOR=40
    machines
    if [ "$1" = move ]; then pouch_up raghav raghav.txt; else kernel_wg raghav; fi
    sleep 0.3
    IRA_ON=0.0.0.0:51820 FOR=38 pouch_up ira ira.txt
    sleep 1
    echo "ira# ping -D -O -i 0.5 -c 60 10.9.0.2"
    ip netns exec ${P}ira ping -D -O -i 0.5 -c 60 10.9.0.2 >"$LOGS/ping.txt" 2>&1 &
    PINGS=$!
    sleep 10
    echo "ira# ip addr add 192.0.2.11/24 dev eth0; ip addr del 192.0.2.1/24 dev eth0   (at 10 s: the train leaves the station Wi-Fi)"
    ip -n ${P}ira addr add 192.0.2.11/24 dev eth0
    ip -n ${P}ira addr del 192.0.2.1/24 dev eth0
    wait "$PINGS" || true
    awk -F'[][]' '/^\[/ { if (!t0) t0 = $2; t = $2 - t0
        if (/bytes from/) { ok++; if (gap) { printf "answers again at %.1f s\n", t; gap = 0 } }
        else if (/no answer/) { no++; if (!gap) { printf "no answer from %.1f s:%s\n", t, $3; gap = 1 } } }
      END { printf "answers: %d, unanswered: %d\n", ok, no }' "$LOGS/ping.txt"
    tail -n 2 "$LOGS/ping.txt" | head -1
    if [ "$1" = move-kernel ]; then
      echo "raghav# wg show wg0 endpoints"
      ip netns exec ${P}raghav wg show wg0 endpoints
    fi
    wait "$IRA_PID" 2>/dev/null || true
    echo "--- Ira's pouch"
    grep -E 'letter 1|letter 2|tally' "$LOGS/ira.txt" || true
    if [ "$1" = move ]; then
      wait "$RAGHAV_PID" 2>/dev/null || true
      echo "--- Raghav's pouch"
      grep -E 'letter 1|tally' "$LOGS/raghav.txt" || true
    fi
    ;;
  down) down ;;
  *) echo "usage: sudo sh ch08-cookies/netns.sh wall|flood [FLAGS]|kernel|kernel-reverse|steal [--quick-fix-cookie-ip-only]|move|move-kernel|down" >&2; exit 1 ;;
esac
