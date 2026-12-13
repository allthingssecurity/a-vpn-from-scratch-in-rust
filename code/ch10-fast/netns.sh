#!/bin/sh
# Chapter 10's runs inside the lab VM: how fast the tunnel is, where the
# time goes, and whether the replay window still holds.
# Three machines (network namespaces) on one cable, the station Wi-Fi
# 192.0.2.0/24: Ira's laptop 192.0.2.1, Raghav's box 192.0.2.2, Manav's
# laptop 192.0.2.3 (on the path only in `manav`). Inside the tunnel: Ira
# 10.9.0.1, Raghav 10.9.0.2. From code/, as root:
#   sudo sh ch10-fast/netns.sh speed IMPL [tcp|udp] [SECONDS]
#        # one iperf3 run, Ira to Raghav; IMPL is pouch, before (chapter
#        # 9's pouch, $BEFORE), wggo (wireguard-go) or kernel; extra pouch
#        # flags go in FLAGS="--batch 1"
#   sudo sh ch10-fast/netns.sh table [RUNS]       # the chapter's table: every IMPL, TCP and UDP, RUNS times (5)
#   sudo sh ch10-fast/netns.sh steps [RUNS]       # pouch one improvement at a time, TCP (3)
#   sudo sh ch10-fast/netns.sh profile IMPL       # perf on both pouches during 10 s of TCP
#   sudo sh ch10-fast/netns.sh mix                # pouch against the kernel and wireguard-go, both ways
#   sudo sh ch10-fast/netns.sh ping-load          # pings while iperf3 runs, for every IMPL
#   sudo sh ch10-fast/netns.sh manav              # Manav copies, holds and drops, under load
#   sudo sh ch10-fast/netns.sh down
# The private keys in the config files are TEST KEYS from the book's fixed
# seed: never use them for anything real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
BEFORE=${BEFORE:-/tmp/pouch-0.9}
WGGO=${WGGO:-$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)/referees/wireguard-go/wireguard-go}
LOGS=${LOGS:-/tmp/pouch-ch10}
FLAGS=${FLAGS:-}
# Names nobody else picks (chapter 7's shared-VM lesson): namespaces c10-*,
# the bridge br10, cables v10-*, the wireguard-go cards wg10i and wg10r.
P=c10-
NS="ira raghav manav"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces, TUN devices and the referees need root)" >&2; exit 1; }
export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}

down() {
  for n in $NS; do
    pids=$(ip netns pids "$P$n" 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  sleep 0.3
  for n in $NS; do ip link del "v10-$n" 2>/dev/null || true; ip netns del "$P$n" 2>/dev/null || true; done
  rm -f /etc/wireguard/c10-*.conf
  ip link del br10 2>/dev/null || true
  for _ in $(seq 1 20); do ip link show br10 >/dev/null 2>&1 || break; sleep 0.1; done
}
machines() {
  down
  mkdir -p "$LOGS/bin"
  ip link add br10 type bridge
  ip link set br10 up
  i=1
  for n in ira raghav manav; do
    ip netns add "$P$n"
    ip -n "$P$n" link set lo up
    ip netns exec "$P$n" sysctl -q -w net.ipv6.conf.all.disable_ipv6=1
    ip link add "v10-$n" type veth peer name eth0 netns "$P$n"
    ip link set "v10-$n" master br10 up
    ip -n "$P$n" addr add "192.0.2.$i/24" dev eth0
    ip -n "$P$n" link set eth0 up
    i=$((i + 1))
  done
}
card() { # card NS DEV ADDR
  for _ in $(seq 1 30); do
    ip -n "$P$1" link show "$2" >/dev/null 2>&1 && break
    sleep 0.1
  done
  ip -n "$P$1" addr add "$3" dev "$2"
  ip -n "$P$1" link set "$2" mtu 1420 up
}
addr_of() { awk -F' *= *' '/^Address/ { print $2 }' "$HERE/$1"; }
# peer NS CONF IMPL: one side of the tunnel, from the same config file
peer() {
  _n=$1 _conf=$2 _impl=$3
  case $_impl in
    pouch | before)
      _bin=$POUCH; [ "$_impl" = before ] && _bin=$BEFORE
      [ -x "$_bin" ] || { echo "netns.sh: no $_bin (README step 1)" >&2; exit 1; }
      cp "$_bin" "$LOGS/bin/pouch-$_n"
      _flags=$FLAGS; [ "$_impl" = before ] && _flags=
      ip netns exec "$P$_n" "$LOGS/bin/pouch-$_n" up --config "$HERE/$_conf" --name pouch0 \
        --who "$_n" ${FOR:+--for $FOR} $_flags >"$LOGS/$_n.txt" 2>&1 &
      card "$_n" pouch0 "$(addr_of "$_conf")"
      ;;
    kernel | wggo)
      install -m 600 "$HERE/$_conf" "/etc/wireguard/c10-$_conf"
      if [ "$_impl" = wggo ]; then
        [ -x "$WGGO" ] || { echo "netns.sh: no wireguard-go: sh code/lab/setup.sh wggo, from the Mac" >&2; exit 1; }
        # one control socket per card, and the sockets share one folder:
        # a name per side (wg10i, wg10r)
        _dev=wg10$(echo "$_n" | cut -c1)
        ip netns exec "$P$_n" env LOG_LEVEL=error "$WGGO" "$_dev" >"$LOGS/wggo-$_n.txt" 2>&1
        for _ in $(seq 1 50); do [ -S "/var/run/wireguard/$_dev.sock" ] && break; sleep 0.1; done
      else
        _dev=wg0
        ip -n "$P$_n" link add wg0 type wireguard
      fi
      wg-quick strip "/etc/wireguard/c10-$_conf" | ip netns exec "$P$_n" wg setconf "$_dev" /dev/stdin
      card "$_n" "$_dev" "$(addr_of "$_conf")"
      ;;
  esac
}
# tunnel IMPL: both sides, a handshake, and iperf3's server at Raghav's
tunnel() {
  machines
  peer raghav raghav.conf "$1"
  peer ira ira.conf "$1"
  sleep 0.5
  for _ in 1 2 3 4 5; do
    ip netns exec ${P}ira ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1 && break
  done
  ip netns exec ${P}raghav iperf3 -s -D -B 10.9.0.2 -I "$LOGS/iperf3.pid"
  sleep 0.3
}
# once PROTO SECONDS: one iperf3 run; prints the receiver's line
once() {
  if [ "$1" = udp ]; then
    # as fast as it can, datagrams that fill the 1,420-byte card
    ip netns exec ${P}ira iperf3 -c 10.9.0.2 -t "$2" -f m -u -b 0 -l 1392 | grep receiver
  else
    ip netns exec ${P}ira iperf3 -c 10.9.0.2 -t "$2" -f m | grep receiver
  fi
}
mbits() { awk '{ for (i = 1; i < NF; i++) if ($(i+1) == "Mbits/sec") print $i }'; }
# summary LABEL NUMBERS...: median, slowest and fastest
summary() {
  _label=$1; shift
  printf '%s\n' "$@" | sort -n | awk -v l="$_label" '{ v[NR] = $1 } END {
    printf "%-34s median %5d Mbit/s (%d to %d), %d runs\n", l, v[int((NR + 1) / 2)], v[1], v[NR], NR }'
}
series() { # series IMPL PROTO RUNS SECONDS LABEL
  tunnel "$1"
  _all=
  for k in $(seq 1 "$3"); do
    line=$(once "$2" "$4")
    echo "  run $k: $line"
    _all="$_all $(echo "$line" | mbits)"
    sleep 0.5
  done
  summary "$5" $_all
  down
}
case ${1:-} in
  speed)
    impl=${2:-pouch} proto=${3:-tcp} secs=${4:-10}
    tunnel "$impl"
    echo "ira# iperf3 -c 10.9.0.2 -t $secs ($proto, $impl${FLAGS:+ $FLAGS})"
    once "$proto" "$secs"
    ;;
  table)
    runs=${2:-5}
    echo "iperf3 3.20 in the lab VM (2 processors), Ira to Raghav through each tunnel, 5 s a run, $runs runs each"
    for proto in tcp udp; do
      for impl in before pouch wggo kernel; do
        echo "--- $impl, $proto"
        series "$impl" "$proto" "$runs" 5 "$impl $proto" | tee "$LOGS/series.txt"
        tail -n 1 "$LOGS/series.txt" >>"$LOGS/table.txt"
      done
    done
    echo "--- the table"
    cat "$LOGS/table.txt"; rm -f "$LOGS/table.txt"
    ;;
  steps)
    runs=${2:-3}
    echo "iperf3 TCP, 5 s a run, $runs runs each: pouch one improvement at a time"
    series before tcp "$runs" 5 "0 chapter 9's pouch" | tail -n 1
    FLAGS="--batch 1"
    series pouch tcp "$runs" 5 "1+2 buffers, crypto (--batch 1)" | tail -n 1
    FLAGS=""
    series pouch tcp "$runs" 5 "3 batches of 32" | tail -n 1
    FLAGS="--workers 2"
    series pouch tcp "$runs" 5 "4 two workers (--workers 2)" | tail -n 1
    ;;
  profile)
    impl=${2:-pouch}
    command -v perf >/dev/null || { echo "netns.sh: no perf: sudo apt install linux-tools-\$(uname -r)" >&2; exit 1; }
    tunnel "$impl"
    ip netns exec ${P}ira iperf3 -c 10.9.0.2 -t 10 -f m >"$LOGS/iperf-profile.txt" &
    client=$!
    sleep 2
    for n in ira raghav; do
      pid=$(pgrep -f "$LOGS/bin/pouch-$n" | head -n 1)
      perf record -q -F 999 -p "$pid" -o "$LOGS/perf-$n.data" -- sleep 3 2>/dev/null
    done
    wait "$client"
    grep receiver "$LOGS/iperf-profile.txt"
    for n in ira raghav; do
      perf report -i "$LOGS/perf-$n.data" --stdio --no-children --sort sym \
        --percent-limit 0.01 2>/dev/null | grep -E '^ +[0-9]+\.[0-9]+%' >"$LOGS/perf-$n.txt"
      echo "--- perf report, $n's pouch ($impl), the functions over 1% of its time"
      awk '$1 + 0 >= 1' "$LOGS/perf-$n.txt" | sed 's/  *$//'
      echo "--- the same samples in groups ([k]: in the kernel, for pouch)"
      awk '{ p = $1 + 0; s = $0
        if (s ~ /\[k\]/) g = "the kernel: system calls, TUN, UDP"
        else if (s ~ /chacha20/) g = "ChaCha20"
        else if (s ~ /poly1305/) g = "Poly1305"
        else if (s ~ /memcpy|memmove|memset|malloc|free|alloc|realloc|aead::seal|aead::open|tag_of|transport::/) g = "buffers and copies"
        else if (s ~ /[Mm]utex|futex|lock/) g = "waiting for the lock"
        else g = "the rest: pouch and the C library"
        t[g] += p } END { for (g in t) printf "%6.1f%%  %s\n", t[g], g }' "$LOGS/perf-$n.txt" | sort -rn
    done
    ;;
  mix)
    # pouch 0.10 on one side, a referee on the other, both ways round:
    # the faster sums still speak the same letters
    for pair in "pouch kernel" "kernel pouch" "pouch wggo" "wggo pouch"; do
      _i=${pair% *} _r=${pair#* }
      machines
      peer raghav raghav.conf "$_r"
      peer ira ira.conf "$_i"
      sleep 0.5
      for _ in 1 2 3 4 5; do
        ip netns exec ${P}ira ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1 && break
      done
      ip netns exec ${P}raghav iperf3 -s -D -B 10.9.0.2 -I "$LOGS/iperf3.pid"
      sleep 0.3
      echo "--- Ira: $_i, Raghav: $_r"
      echo "ira# ping -c 5 -i 0.2 10.9.0.2"
      ip netns exec ${P}ira ping -c 5 -i 0.2 10.9.0.2 | grep -E 'packets transmitted'
      echo "ira# iperf3 -c 10.9.0.2 -t 5"
      once tcp 5
      down
    done
    ;;
  ping-load)
    for impl in before pouch wggo kernel; do
      tunnel "$impl"
      echo "--- $impl"
      echo "ira# ping -c 20 -i 0.1 10.9.0.2   (quiet)"
      ip netns exec ${P}ira ping -c 20 -i 0.1 10.9.0.2 | tail -n 1
      ip netns exec ${P}ira iperf3 -c 10.9.0.2 -t 6 -f m >"$LOGS/iperf-ping.txt" &
      client=$!
      sleep 1
      echo "ira# ping -c 40 -i 0.1 10.9.0.2   (while iperf3 sends)"
      ip netns exec ${P}ira ping -c 40 -i 0.1 10.9.0.2 | tail -n 2
      wait "$client"
      down
    done
    ;;
  manav)
    FOR=12
    machines
    peer raghav raghav.conf pouch
    echo "manav# pouch tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 --copy 5 --hold 7 --drop 11"
    ip netns exec ${P}manav "$POUCH" tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 \
      --copy 5 --hold 7 --drop 11 >"$LOGS/manav.txt" 2>&1 &
    peer ira ira-manav.conf pouch
    sleep 0.5
    ip netns exec ${P}ira ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1 || true
    ip netns exec ${P}raghav iperf3 -s -D -B 10.9.0.2 -I "$LOGS/iperf3.pid"
    sleep 0.3
    echo "ira# iperf3 -c 10.9.0.2 -t 5   (through Manav${FLAGS:+; pouch $FLAGS})"
    ip netns exec ${P}ira iperf3 -c 10.9.0.2 -t 5 -f m | grep -E 'sender|receiver'
    # both pouches stop by themselves at 12 s and print their tallies
    for n in raghav ira; do
      while pgrep -f "$LOGS/bin/pouch-$n" >/dev/null; do sleep 0.2; done
    done
    to_r=$(grep -c "from 192.0.2.1:51820, counter .*: sent twice" "$LOGS/manav.txt" || true)
    held=$(grep -c "from 192.0.2.1:51820, counter .*: held back" "$LOGS/manav.txt" || true)
    dropped=$(grep -c "from 192.0.2.1:51820, counter .*: dropped" "$LOGS/manav.txt" || true)
    echo "Manav, Ira to Raghav: $to_r letters sent twice, $held held back, $dropped dropped"
    echo "--- Raghav's pouch"
    grep -E "tally|Copy, refused|late" "$LOGS/raghav.txt" | head -n 8
    ;;
  down) down ;;
  *) echo "usage: sudo sh ch10-fast/netns.sh speed IMPL [tcp|udp] [S]|table [RUNS]|steps [RUNS]|profile IMPL|ping-load|manav|down" >&2; exit 1 ;;
esac
down
