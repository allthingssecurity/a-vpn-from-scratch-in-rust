#!/bin/sh
# Chapter 13's runs inside the lab VM: Tanvi's relay. Chapter 12's
# machines (network namespaces, now c13-*), with Manav's laptop beside
# Ira's on Ekta's Wi-Fi:
#
#   Raghav's box 192.168.1.10 ┐
#   Kusum's PC   192.168.1.20 ┴ Ganpat kaka's gate: lan 192.168.1.1,
#        wan 100.64.7.2 ── the provider's gate: 100.64.7.1, out 198.51.100.7
#        ── the internet (c13-net: 198.51.100.1, 192.0.2.1, 203.0.113.1)
#   Tanvi's server: 192.0.2.50 and 192.0.2.51: STUN on UDP 3478 (both),
#        the meeting point on 192.0.2.50 UDP 3479, the relay on
#        192.0.2.50 TCP 443
#   Ekta's Wi-Fi box: out 203.0.113.20, lan 172.16.5.1 ── Ira 172.16.5.10,
#        Manav 172.16.5.30
#
# Every gate is nftables `masquerade` and turns away whatever arrives from
# outside without a line in its register (conntrack). STRICT=provider
# makes the provider's gate `masquerade random`, chapter 12's strict gate.
# From code/, as root:
#   sudo sh ch13-relay/netns.sh relay           # strict gate: the tunnel through the relay, a ping, the proof
#   sudo sh ch13-relay/netns.sh noudp           # Ekta's box drops all UDP: the relay over TCP still works
#   sudo sh ch13-relay/netns.sh measure [RUNS]  # ordinary gates: direct, then relayed: ping and iperf3
#   sudo sh ch13-relay/netns.sh meltdown [RUNS] # 10 ms and 1% loss each way on Ekta's line: TCP inside TCP
#   sudo sh ch13-relay/netns.sh manav [no-check]  # Manav claims Raghav's key
#   sudo sh ch13-relay/netns.sh upgrade         # strict, relayed; the gate is fixed; the direct way again
#   sudo sh ch13-relay/netns.sh up [STRICT]     # build the lab and leave it up
#   sudo sh ch13-relay/netns.sh down
# The private keys here are TEST KEYS from the book's fixed seed: never
# use them for anything real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
LOGS=${LOGS:-/tmp/pouch-ch13}
P=c13-
NS="raghav kusum gate provider net tanvi ekta ira manav"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces and nftables need root)" >&2; exit 1; }
export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
X() { n=$1; shift; ip netns exec "$P$n" "$@"; }
STUN1=192.0.2.50:3478 STUN2=192.0.2.51:3478 MEET=192.0.2.50:3479
RELAY=192.0.2.50:443 RELAY_KEY=cftJolhKq83gqmb872Oczjt1Ed9ewzi7ibrbd5uLNTQ=
RAGHAV_PUB=2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=
RELAY_FLAGS=${RELAY_FLAGS:-}
IRA_ON=172.16.5.10:51820 RAGHAV_ON=192.168.1.10:51820
IRA_PUB=CkrMVJkrRerZ1RM69xMMghQiwAQ7CVUVJ3q1Mht/mlk=

down() {
  for n in $NS; do
    pids=$(ip netns pids "$P$n" 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  sleep 0.3
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; done
  rm -f /etc/wireguard/c13-*.key
}

cable() { ip link add "$2" netns "$P$1" type veth peer name "$4" netns "$P$3"; }
addr() { ip -n "$P$1" addr add "$3" dev "$2"; ip -n "$P$1" link set "$2" up; }
addr6() { ip -n "$P$1" -6 addr add "$3" dev "$2" nodad; }

# rules ROUTER FLAGS: the register, as in chapter 11
rules() {
  X "$1" nft -f - <<NFT
table ip gate {
  chain out {
    type nat hook postrouting priority srcnat;
    oifname "wan" masquerade $2
  }
  chain through {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname "lan" accept
    ct status dnat accept
    counter comment "turned away"
  }
  chain to_me {
    type filter hook input priority filter; policy accept;
    iifname "wan" ct state established,related accept
    iifname "wan" counter drop comment "turned away"
  }
}
NFT
}

up() {
  down
  mkdir -p "$LOGS"
  for n in $NS; do
    ip netns add "$P$n"
    ip -n "$P$n" link set lo up
  done
  ip -n "${P}gate" link add lan type bridge
  addr gate lan 192.168.1.1/24
  for n in raghav kusum; do
    cable "$n" eth0 gate "to-$n"
    ip -n "${P}gate" link set "to-$n" master lan up
  done
  addr raghav eth0 192.168.1.10/24
  addr kusum eth0 192.168.1.20/24
  cable gate wan provider lan
  addr gate wan 100.64.7.2/24
  addr provider lan 100.64.7.1/24
  cable provider wan net to-provider
  addr provider wan 198.51.100.7/24
  addr net to-provider 198.51.100.1/24
  cable tanvi eth0 net to-tanvi
  addr tanvi eth0 192.0.2.50/24
  ip -n "${P}tanvi" addr add 192.0.2.51/24 dev eth0
  addr net to-tanvi 192.0.2.1/24
  cable ekta wan net to-ekta
  addr ekta wan 203.0.113.20/24
  addr net to-ekta 203.0.113.1/24
  ip -n "${P}ekta" link add lan type bridge
  addr ekta lan 172.16.5.1/24
  for n in ira manav; do
    cable "$n" eth0 ekta "to-$n"
    ip -n "${P}ekta" link set "to-$n" master lan up
  done
  addr ira eth0 172.16.5.10/24
  addr manav eth0 172.16.5.30/24
  for n in raghav kusum; do ip -n "$P$n" route add default via 192.168.1.1; done
  ip -n "${P}gate" route add default via 100.64.7.1
  ip -n "${P}provider" route add default via 198.51.100.1
  ip -n "${P}tanvi" route add default via 192.0.2.1
  ip -n "${P}ekta" route add default via 203.0.113.1
  ip -n "${P}ira" route add default via 172.16.5.1
  ip -n "${P}manav" route add default via 172.16.5.1
  for n in gate provider net ekta; do
    X "$n" sysctl -q -w net.ipv4.ip_forward=1
  done
  # the gates
  rules gate ""
  if [ "${STRICT:-}" = provider ] || [ "${STRICT:-}" = both ]; then rules provider random; else rules provider ""; fi
  if [ "${STRICT:-}" = both ]; then rules ekta random; else rules ekta ""; fi
}

register() { # register ROUTER NAME PROTO
  echo "--- $2's register (conntrack -L -p $3, in c13-$1)"
  X "$1" conntrack -L -p "$3" 2>/dev/null | sort -k4 || true
}
turned_away() {
  c=$(X "$1" nft list table ip gate | sed -n 's/.*counter packets \([0-9]*\) bytes \([0-9]*\) drop.*/\1 letters, \2 bytes/p')
  echo "$2 turned away at its own door: $c"
}
servers() { # Tanvi's STUN server (both addresses, and IPv6) and her meeting point
  X tanvi "$POUCH" stun-server --on "$STUN1" --on "$STUN2" \
    --as "Tanvi's STUN server" >"$LOGS/stun-server.txt" 2>&1 &
  X tanvi "$POUCH" meet-server --on "$MEET" --as "Tanvi's meeting point" >"$LOGS/meet.txt" 2>&1 &
  X tanvi "$POUCH" relay-server --on "$RELAY" --key "$HERE/tanvi.key" $RELAY_FLAGS \
    >"$LOGS/relay.txt" 2>&1 &
  sleep 0.3
}
card() { # card NS DEV ADDR MTU
  for _ in $(seq 1 30); do
    ip -n "$P$1" link show "$2" >/dev/null 2>&1 && break
    sleep 0.1
  done
  X "$1" sysctl -q -w "net.ipv6.conf.$2.disable_ipv6=1" || true
  ip -n "$P$1" addr add "$3" dev "$2"
  ip -n "$P$1" link set "$2" mtu "$4" up
}
addr_of() { awk -F' *= *' '/^Address/ { print $2 }' "$HERE/$1"; }
pouch_up() { # pouch_up NS LOG CONF FOR [FLAGS]
  _n=$1 _log=$2 _conf=$3 _for=$4; shift 4
  echo "$_n# pouch up --config ch13-relay/$_conf --name pouch0 $*"
  ip netns exec "$P$_n" "$POUCH" up --config "$HERE/$_conf" --name pouch0 --for "$_for" "$@" \
    >"$LOGS/$_log" 2>&1 &
  card "$_n" pouch0 "$(addr_of "$_conf")" 1420
}
pings() { # pings NS COUNT TO [ping flags]: a short ping, its summary lines
  _n=$1 _c=$2 _to=$3; shift 3
  echo "$_n# ping -c $_c $* $_to"
  X "$_n" ping -c "$_c" -W 2 "$@" "$_to" 2>&1 | grep -E 'bytes from|transmitted' || true
}


RF="--relay $RELAY --relay-key $RELAY_KEY"
PUNCH="--stun $STUN1 --stun $STUN2 --meet $MEET"
# both NAME_FLAGS...: Raghav's pouch, then Ira's half a second later
both() { # both SECONDS RAGHAV_FLAGS -- IRA_FLAGS
  _for=$1; shift
  _r=""; while [ "$1" != "--" ]; do _r="$_r $1"; shift; done; shift
  pouch_up raghav raghav.txt raghav.conf "$_for" --on "$RAGHAV_ON" $_r
  sleep 0.5
  pouch_up ira ira.txt ira.conf "$_for" --who Ira --on "$IRA_ON" "$@"
}
proof() { # Revati's proof, 1 MiB, from the press's PC to Ira, through the tunnel
  python3 -c 'import random; random.seed(13); import sys; sys.stdout.buffer.write(bytes(random.getrandbits(8) for _ in range(1 << 20)))' >"$LOGS/revati-proof.png"
  X raghav sh -c "cd '$LOGS' && exec python3 -m http.server 8080 --bind 10.9.0.2" >/dev/null 2>&1 &
  sleep 0.8
  echo "ira# curl -s -o revati-proof.png http://10.9.0.2:8080/revati-proof.png"
  X ira curl -s -o "$LOGS/got-proof.png" -w "  %{size_download} bytes in %{time_total} s\n" \
    http://10.9.0.2:8080/revati-proof.png || echo "  curl failed"
  echo "  sent:     $(sha256sum <"$LOGS/revati-proof.png" | cut -c1-16)..."
  echo "  received: $(sha256sum <"$LOGS/got-proof.png" 2>/dev/null | cut -c1-16)..."
}
rtt() { # rtt NS TO COUNT: ping's summary line
  X "$1" ping -c "$3" -i 0.2 -W 2 "$2" 2>&1 | grep -E 'transmitted|rtt' || true
}
speed() { # speed SECONDS: iperf3 from Ira to the press's PC, the receiver's Mbit/s
  X ira iperf3 -c 10.9.0.2 -t "$1" -J 2>/dev/null | python3 -c '
import json, sys
try:
    j = json.load(sys.stdin)
    e = j["end"]
    print("%.0f Mbit/s, %d resent" % (e["sum_received"]["bits_per_second"] / 1e6, e["sum_sent"].get("retransmits", 0)))
except Exception as x:
    print("iperf3 failed:", x)'
}
lossy() { # lossy DELAY LOSS: Manav's line, both ways on Ekta's link to the internet
  # a 50 Mbit/s line with room to queue; the offloads off, so the kernel
  # does not glue TCP segments into 64 KB pieces that netem would drop
  # (or keep) whole, and the loss falls on real packets, as on a real line
  for e in "ekta wan" "net to-ekta"; do
    set -- $e "$1" "$2"
    X "$1" ethtool -K "$2" gso off tso off gro off >/dev/null 2>&1 || true
    X "$1" tc qdisc replace dev "$2" root netem delay "$3" loss "$4" rate 50mbit limit 10000
    shift 2
  done
}

mode=${1:-}
case $mode in
  down) down; exit 0 ;;
  up) STRICT=${2:-} up; echo "the lab is up (strict: ${2:-none}); sudo sh ch13-relay/netns.sh down when done"; exit 0 ;;
esac
trap down EXIT INT TERM

case $mode in
  relay)
    STRICT=provider; up; servers
    echo "--- the gates: Ganpat kaka's ordinary; the provider's strict; Ekta's ordinary"
    both 30 $PUNCH $RF -- $PUNCH $RF
    sleep 6
    X ekta tcpdump -n -i wan -c 8 'tcp port 443 and tcp[tcpflags] & tcp-push != 0' >"$LOGS/ekta-tcp.txt" 2>/dev/null &
    _t=$!
    sleep 0.5
    echo "ira# ping -c 3 -i 0.5 10.9.0.2"
    X ira ping -c 3 -i 0.5 -W 2 10.9.0.2 2>&1 | grep -E 'bytes from|transmitted' || true
    proof
    sleep 0.5; kill $_t 2>/dev/null || true; sleep 0.3
    echo "--- Ekta's box, on its line to the internet (tcpdump -n -i wan 'tcp port 443', frames only)"
    cat "$LOGS/ekta-tcp.txt"
    register gate "Ganpat kaka's gate" tcp
    register ekta "Ekta's Wi-Fi box" tcp
    turned_away provider "The provider's gate"
    echo "--- Ira's pouch"; cat "$LOGS/ira.txt"
    echo "--- Raghav's pouch"; cat "$LOGS/raghav.txt"
    sleep 1
    echo "--- Tanvi's relay's log"; cat "$LOGS/relay.txt"
    ;;
  noudp)
    up
    X ekta nft -f - <<NFT
table ip station {
  chain no_udp {
    type filter hook forward priority filter - 1;
    iifname "lan" meta l4proto udp counter drop comment "no UDP"
  }
}
NFT
    servers
    echo "--- the gates: all ordinary; Ekta's box drops every UDP letter from the station"
    both 25 $PUNCH --meet-wait 5000 $RF -- $PUNCH $RF
    sleep 9
    echo "ira# ping -c 3 -i 0.5 10.9.0.2"
    X ira ping -c 3 -i 0.5 -W 2 10.9.0.2 2>&1 | grep -E 'bytes from|transmitted' || true
    echo "--- Ekta's box: UDP from the station, dropped: $(X ekta nft list table ip station | sed -n 's/.*counter packets \([0-9]*\) bytes \([0-9]*\) drop.*/\1 letters, \2 bytes/p')"
    echo "--- Ira's pouch"; cat "$LOGS/ira.txt"
    echo "--- Raghav's pouch"; cat "$LOGS/raghav.txt"
    echo "--- Tanvi's relay's log"; cat "$LOGS/relay.txt"
    ;;
  measure)
    runs=${2:-3}
    for way in direct relayed; do
      up; servers
      if [ $way = direct ]; then both 60 $PUNCH -- $PUNCH
      else both 60 $RF --relay-always -- $RF --relay-always; fi
      sleep 6
      X ira ping -c 1 -W 2 10.9.0.2 >/dev/null 2>&1 || true
      X raghav iperf3 -s -B 10.9.0.2 -D
      sleep 0.5
      echo "--- $way: ping -c 20 -i 0.2 10.9.0.2"
      rtt ira 10.9.0.2 20
      i=1
      while [ $i -le "$runs" ]; do
        echo "$way, iperf3 -t 5, run $i: $(speed 5)"
        i=$((i + 1))
      done
      grep -E 'endpoint|goes through' "$LOGS/ira.txt" | head -n 3
      down
    done
    ;;
  meltdown)
    runs=${2:-2}
    for way in direct relayed; do
      for loss in 0% 1%; do
        up; servers
        if [ $way = direct ]; then both 60 $PUNCH -- $PUNCH
        else both 60 $RF --relay-always -- $RF --relay-always; fi
        sleep 6
        X ira ping -c 1 -W 2 10.9.0.2 >/dev/null 2>&1 || true
        lossy 10ms "$loss"
        X raghav iperf3 -s -B 10.9.0.2 -D
        sleep 0.5
        i=1
        while [ $i -le "$runs" ]; do
          echo "$way, 10 ms and $loss loss each way, iperf3 -t 10, run $i: $(speed 10)"
          i=$((i + 1))
        done
        down
      done
    done
    ;;
  manav)
    check=${2:-}
    if [ "$check" = no-check ]; then RELAY_FLAGS=--quick-fix-no-check; fi
    up; servers
    echo "--- Tanvi's relay $( [ -n "$RELAY_FLAGS" ] && echo "with Raghav's quick fix: no key check" || echo "checks every key")"
    both 25 $RF --relay-always -- $RF --relay-always
    sleep 6
    echo "ira# ping -c 3 -i 0.5 10.9.0.2"
    X ira ping -c 3 -i 0.5 -W 2 10.9.0.2 2>&1 | grep -E 'transmitted' || true
    echo "manav# pouch relay-claim --relay $RELAY --relay-key $RELAY_KEY --claim $RAGHAV_PUB --for 6"
    X manav "$POUCH" relay-claim --relay "$RELAY" --relay-key "$RELAY_KEY" --claim "$RAGHAV_PUB" --for 6 \
      >"$LOGS/manav.txt" 2>&1 &
    _m=$!
    sleep 1
    echo "ira# ping -c 3 -i 0.5 10.9.0.2"
    X ira ping -c 3 -i 0.5 -W 2 10.9.0.2 2>&1 | grep -E 'transmitted' || true
    wait $_m || true
    echo "--- Manav"; cat "$LOGS/manav.txt"
    echo "--- Tanvi's relay's log"; cat "$LOGS/relay.txt"
    ;;
  upgrade)
    STRICT=provider; up; servers
    both 65 $PUNCH $RF --retry-direct 15 -- $PUNCH $RF --retry-direct 15
    sleep 6
    echo "ira# ping -c 3 -i 0.5 10.9.0.2"
    X ira ping -c 3 -i 0.5 -W 2 10.9.0.2 2>&1 | grep -E 'transmitted' || true
    echo "--- the provider's gate becomes ordinary again (masquerade; its UDP lines struck out)"
    X provider nft delete table ip gate
    rules provider ""
    X provider conntrack -D -p udp >/dev/null 2>&1 || true
    sleep 35
    echo "ira# ping -c 3 -i 0.5 10.9.0.2"
    X ira ping -c 3 -i 0.5 -W 2 10.9.0.2 2>&1 | grep -E 'transmitted' || true
    sleep 1
    echo "--- Ira's pouch"; grep -E 'relay|direct|endpoint|hole|knocked' "$LOGS/ira.txt"
    echo "--- Raghav's pouch"; grep -E 'relay|direct|endpoint|hole|knocked' "$LOGS/raghav.txt"
    sleep 10
    echo "--- Tanvi's relay's log"; cat "$LOGS/relay.txt"
    ;;
  *) sed -n '2,32p' "$0"; exit 1 ;;
esac
