#!/bin/sh
# Chapter 6's whole tunnel against the referees, inside the lab VM. Three
# machines on one wire, as in chapters 2 to 5: ira (192.0.2.1), raghav
# (192.0.2.2) and manav (192.0.2.3). Inside the tunnel, Ira's laptop is
# 10.9.0.1 and Raghav's PC 10.9.0.2. From code/, as root:
#   sudo sh ch06-transport/netns.sh kernel          # pouch (Ira) <-> the kernel (Raghav)
#   sudo sh ch06-transport/netns.sh kernel-reverse  # the kernel (Ira) <-> pouch (Raghav)
#   sudo sh ch06-transport/netns.sh wggo            # pouch (Ira) <-> wireguard-go (Raghav)
#   sudo sh ch06-transport/netns.sh wggo-reverse    # wireguard-go (Ira) <-> pouch (Raghav)
#   sudo sh ch06-transport/netns.sh manav [--quick-fix-greater-only]
#                     # the kernel (Ira) -> Manav's tamperer -> pouch (Raghav)
#   sudo sh ch06-transport/netns.sh both-kernel     # the kernel on both sides
#   sudo sh ch06-transport/netns.sh down
# Each mode starts both sides, pings both ways, fetches Revati's proof from
# the press's PC through the tunnel, prints the referee's `wg show` and
# pouch's log (pouch stops itself after FOR seconds and prints its tally),
# and leaves the machines up for more pings until `down` or the next mode.
# The two private keys are TEST KEYS made for the book (chapter 5's), typed
# here in the open: never use them for anything real. pouch's side of the
# handshake is seeded and its clock fixed (POUCH_SEED, POUCH_NOW); REAL=1
# uses the OS's randomness and the real clock. The referees are always real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
WGGO=${WGGO:-$(ls /home/*/referees/wireguard-go/wireguard-go 2>/dev/null | head -1)}
LOGS=${LOGS:-/tmp/pouch-ch06}
FOR=${FOR:-20}
IRA_KEY=eJL2xpN85AKNvFtiNQNXtQ3V4BwWmFvca0+6actgqHw=
IRA_PUB=CkrMVJkrRerZ1RM69xMMghQiwAQ7CVUVJ3q1Mht/mlk=
RAGHAV_KEY=GEQNFo8jSprYdyLNulAccKxsC/XYembQALCMwJpwBmY=
RAGHAV_PUB=2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
NS="ira raghav manav"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces, TUN devices and the referees need root)" >&2; exit 1; }
if [ -z "${REAL:-}" ]; then
  export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
fi

down() {
  pkill -f 'release/pouch (up|tamper)' 2>/dev/null || true
  pkill -f 'wireguard-go -f wg0' 2>/dev/null || true
  pkill -f 'http.server 8080' 2>/dev/null || true
  rm -f /var/run/wireguard/wg0.sock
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
machines() {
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
  umask 077
  printf '%s\n' "$IRA_KEY" >"$LOGS/ira.key"
  printf '%s\n' "$RAGHAV_KEY" >"$LOGS/raghav.key"
  umask 022
  # The kernel's notes on letters it drops (dynamic debug).
  modprobe wireguard 2>/dev/null || true
  echo 'module wireguard +p' >/sys/kernel/debug/dynamic_debug/control 2>/dev/null || true
}
# card NS DEV ADDR MTU: wait for the device, give it its tunnel address,
# switch it on (IPv6 off, so the only packets in it are ours).
card() {
  for _ in $(seq 1 30); do
    ip -n "$1" link show "$2" >/dev/null 2>&1 && break
    sleep 0.1
  done
  ip netns exec "$1" sysctl -q -w "net.ipv6.conf.$2.disable_ipv6=1"
  ip -n "$1" addr add "$3" dev "$2"
  ip -n "$1" link set "$2" mtu "$4" up
}
# pouch_up NS ME [FLAGS]: pouch on that machine, in the background.
pouch_up() {
  n=$1 me=$2; shift 2
  if [ "$me" = ira ]; then
    echo "ira# pouch up --on 192.0.2.1:51820 --peer ${PEER:-192.0.2.2:51820} --key ira.key --peer-key $RAGHAV_PUB --name pouch0 --for $FOR $*"
    ip netns exec ira "$POUCH" up --on 192.0.2.1:51820 --peer "${PEER:-192.0.2.2:51820}" \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" --name pouch0 --for "$FOR" "$@" \
      >"$LOGS/pouch.txt" 2>&1 &
    card ira pouch0 10.9.0.1/24 1440
  else
    echo "raghav# pouch up --on 192.0.2.2:51820 --key raghav.key --peer-key $IRA_PUB --name pouch0 --for $FOR $*"
    ip netns exec raghav "$POUCH" up --on 192.0.2.2:51820 \
      --key "$LOGS/raghav.key" --peer-key "$IRA_PUB" --name pouch0 --for "$FOR" "$@" \
      >"$LOGS/pouch.txt" 2>&1 &
    card raghav pouch0 10.9.0.2/24 1440
  fi
}
# referee IMPL NS: the kernel's wg0, or wireguard-go's, on that machine,
# with that side's key (on stdin: lab-probe 2.3) and the other as its peer.
referee() {
  impl=$1 n=$2
  if [ "$n" = ira ]; then KEY=$IRA_KEY PEERPUB=$RAGHAV_PUB ADDR=10.9.0.1/24 OTHER=10.9.0.2/32
  else KEY=$RAGHAV_KEY PEERPUB=$IRA_PUB ADDR=10.9.0.2/24 OTHER=10.9.0.1/32; fi
  if [ "$impl" = kernel ]; then
    echo "$n# ip link add wg0 type wireguard"
    ip -n "$n" link add wg0 type wireguard
  else
    [ -x "$WGGO" ] || { echo "netns.sh: no wireguard-go: sh code/lab/setup.sh wggo, from the Mac" >&2; exit 1; }
    echo "$n# wireguard-go -f wg0"
    ip netns exec "$n" env LOG_LEVEL=error "$WGGO" -f wg0 >"$LOGS/wggo.txt" 2>&1 &
    for _ in $(seq 1 50); do [ -S /var/run/wireguard/wg0.sock ] && break; sleep 0.1; done
  fi
  ENDPOINT=
  [ -n "${REF_ENDPOINT:-}" ] && ENDPOINT="endpoint $REF_ENDPOINT"
  echo "$n# wg set wg0 listen-port 51820 private-key /dev/stdin peer $PEERPUB $ENDPOINT allowed-ips $OTHER"
  # shellcheck disable=SC2086
  printf '%s\n' "$KEY" | ip netns exec "$n" wg set wg0 listen-port 51820 \
    private-key /dev/stdin peer "$PEERPUB" $ENDPOINT allowed-ips "$OTHER"
  card "$n" wg0 "$ADDR" 1420
}
# The proof: 1 MiB, the same bytes every time, served from the press's PC.
proof() {
  python3 -c '
import hashlib, sys
out, block = bytearray(), b"Revati weds: proof v7"
while len(out) < 1 << 20:
    block = hashlib.sha256(block).digest()
    out += block
sys.stdout.buffer.write(bytes(out[: 1 << 20]))' >"$LOGS/revati-proof.png"
  ip netns exec raghav sh -c "cd '$LOGS' && exec python3 -m http.server 8080 --bind 10.9.0.2" >/dev/null 2>&1 &
  sleep 0.5
  echo "ira# curl -s -o revati-proof.png http://10.9.0.2:8080/revati-proof.png"
  ip netns exec ira curl -s -o "$LOGS/got-proof.png" -w "  %{size_download} bytes in %{time_total} s\n" \
    http://10.9.0.2:8080/revati-proof.png
  echo "  sent:     $(sha256sum <"$LOGS/revati-proof.png" | cut -c1-16)..."
  echo "  received: $(sha256sum <"$LOGS/got-proof.png" | cut -c1-16)..."
  pkill -f 'http.server 8080' 2>/dev/null || true
}
pings() {
  echo "ira# ping -c 3 -i 0.2 10.9.0.2"
  ip netns exec ira ping -c 3 -i 0.2 10.9.0.2 | tail -n +2
  echo "raghav# ping -c 3 -i 0.2 10.9.0.1"
  ip netns exec raghav ping -c 3 -i 0.2 10.9.0.1 | tail -n +2
}
finish() {
  echo "$1# wg show wg0"
  ip netns exec "$1" wg show wg0
  echo "--- pouch's log (it stops by itself after $FOR s)"
  wait "$PPID_POUCH" 2>/dev/null || true
  cat "$LOGS/pouch.txt"
}
case ${1:-} in
  kernel | wggo)
    impl=${1%%-*}
    machines
    referee "$impl" raghav
    pouch_up ira ira
    PPID_POUCH=$!
    sleep 0.5
    pings
    proof
    finish raghav
    ;;
  kernel-reverse | wggo-reverse)
    impl=${1%%-*}
    machines
    pouch_up raghav raghav
    PPID_POUCH=$!
    REF_ENDPOINT=192.0.2.2:51820 referee "$impl" ira
    pings
    proof
    finish ira
    ;;
  manav)
    shift
    machines
    pouch_up raghav raghav "$@"
    PPID_POUCH=$!
    echo "manav# pouch tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 --copy 5 --hold 7 --drop 11"
    ip netns exec manav "$POUCH" tamper --on 192.0.2.3:51820 --to 192.0.2.2:51820 \
      --copy 5 --hold 7 --drop 11 >"$LOGS/manav.txt" 2>&1 &
    REF_ENDPOINT=192.0.2.3:51820 referee kernel ira
    echo "ira# ping -c 20 -i 0.2 10.9.0.2"
    ip netns exec ira ping -c 20 -i 0.2 10.9.0.2 | tail -n 3
    echo "--- Manav's log"
    cat "$LOGS/manav.txt"
    finish ira
    ;;
  measure)
    # For the chapter's timings (vm.sh): one ping caught on four cables,
    # then 50 pings and three copies of a 64 MiB file, through pouch and
    # the kernel, then the kernel on both sides, then no tunnel at all.
    FOR=${FOR:-60}
    machines
    referee kernel raghav >/dev/null
    pouch_up ira ira >/dev/null
    PPID_POUCH=$!
    sleep 0.5
    ip netns exec ira ping -c 1 -W 1 10.9.0.2 >/dev/null
    cap() { # cap NS DEV FLAGS... : two packets, at most 5 seconds
      n=$1 d=$2; shift 2
      ip netns exec "$n" timeout 5 tcpdump -tt -n -c 2 -i "$d" "$@" >"$LOGS/hop-$n-$d.txt" 2>/dev/null &
    }
    cap ira pouch0 icmp
    cap ira eth0 -X udp port 51820
    cap raghav eth0 udp port 51820
    cap raghav wg0 icmp
    sleep 1
    ip netns exec ira ping -c 1 10.9.0.2 >/dev/null
    wait_caps() { sleep 1.5; }
    wait_caps
    dd if=/dev/zero of="$LOGS/big.bin" bs=1M count=64 2>/dev/null
    ip netns exec raghav sh -c "cd '$LOGS' && exec python3 -m http.server 8080 --bind 0.0.0.0" >/dev/null 2>&1 &
    sleep 0.5
    rtt() { # rtt LABEL NS ADDR
      ip netns exec "$2" ping -c 50 -i 0.05 -q "$3" >/dev/null 2>&1 || true
      ip netns exec "$2" ping -c 50 -i 0.05 "$3" | sed -n 's/.*time=\([0-9.]*\) ms/\1/p' | sort -n |
        awk -v l="$1" '{v[NR]=$1} END {printf "%s: 50 pings, median %.3f ms, fastest %.3f, slowest %.3f\n", l, v[int((NR+1)/2)], v[1], v[NR]}'
    }
    copy() { # copy LABEL ADDR
      for i in 1 2 3; do
        ip netns exec ira curl -s -o /dev/null -w '%{speed_download}\n' "http://$2:8080/big.bin"
      done | sort -n | awk -v l="$1" '{v[NR]=$1/1048576} END {printf "%s: 64 MiB, 3 copies, median %.0f MiB/s (slowest %.0f, fastest %.0f)\n", l, v[2], v[1], v[3]}'
    }
    rtt "pouch (Ira) and the kernel (Raghav)" ira 10.9.0.2
    copy "pouch (Ira) and the kernel (Raghav)" 10.9.0.2
    ip netns exec raghav wg show wg0 transfer >"$LOGS/measure-transfer.txt"
    kill "$PPID_POUCH" 2>/dev/null || true
    ip -n raghav link del wg0
    referee kernel raghav >/dev/null
    REF_ENDPOINT=192.0.2.2:51820 referee kernel ira >/dev/null
    rtt "the kernel on both sides" ira 10.9.0.2
    copy "the kernel on both sides" 10.9.0.2
    rtt "no tunnel" ira 192.0.2.2
    copy "no tunnel" 192.0.2.2
    pkill -f 'http.server 8080' 2>/dev/null || true
    ;;
  both-kernel)
    machines
    referee kernel raghav
    REF_ENDPOINT=192.0.2.2:51820 referee kernel ira
    pings
    ;;
  down) down ;;
  *) echo "usage: sudo sh ch06-transport/netns.sh kernel|kernel-reverse|wggo|wggo-reverse|manav [--quick-fix-greater-only]|both-kernel|down" >&2; exit 1 ;;
esac
