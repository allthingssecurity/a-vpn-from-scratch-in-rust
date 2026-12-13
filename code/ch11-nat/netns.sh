#!/bin/sh
# Chapter 11's runs inside the lab VM: Ganpat kaka's register (NAT), two
# levels of it, and STUN. Eight machines (network namespaces, c11-*):
#
#   Raghav's box 192.168.1.10 ┐
#   Kusum's PC   192.168.1.20 ┴ Ganpat kaka's gate: lan 192.168.1.1,
#        wan 100.64.7.2 ── the provider's gate: 100.64.7.1, out 198.51.100.7
#        ── the internet (c11-net: 198.51.100.1, 192.0.2.1, 203.0.113.1)
#   Tanvi's server: 192.0.2.50 and 192.0.2.51, STUN on port 3478
#   Ekta's Wi-Fi box: out 203.0.113.20, lan 172.16.5.1 ── Ira 172.16.5.10
#
# Every gate is nftables `masquerade` (it keeps a port when it is free)
# and turns away whatever arrives from outside without a line in its
# register (conntrack), counting it. With --strict, Ganpat kaka's gate
# is `masquerade random`: a new random port for every new destination.
# From code/, as root:
#   sudo sh ch11-nat/netns.sh register         # one question out; both registers
#   sudo sh ch11-nat/netns.sh lifetime         # how long a line lasts (about 3 minutes)
#   sudo sh ch11-nat/netns.sh first-letter     # Ira's hello to the outside address
#   sudo sh ch11-nat/netns.sh quick-fix        # Raghav forwards a port at the gate
#   sudo sh ch11-nat/netns.sh stun [--strict]  # who am I, outside? two servers compared
#   sudo sh ch11-nat/netns.sh referee          # Ubuntu's stun-client against our server
#   sudo sh ch11-nat/netns.sh wall             # both know their outside address; first letters
#   sudo sh ch11-nat/netns.sh up [--strict]    # build the lab and leave it up
#   sudo sh ch11-nat/netns.sh down
# The private keys made here are TEST KEYS from the book's fixed seed:
# never use them for anything real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
LOGS=${LOGS:-/tmp/pouch-ch11}
P=c11-
NS="raghav kusum gate provider net tanvi ekta ira"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces and nftables need root)" >&2; exit 1; }
export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
X() { n=$1; shift; ip netns exec "$P$n" "$@"; }

down() {
  for n in $NS; do
    pids=$(ip netns pids "$P$n" 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  sleep 0.2
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; done
}

# cable A IF_A B IF_B: a veth from namespace A to namespace B
cable() { ip link add "$2" netns "$P$1" type veth peer name "$4" netns "$P$3"; }
addr() { ip -n "$P$1" addr add "$3" dev "$2"; ip -n "$P$1" link set "$2" up; }

# rules ROUTER FLAGS: Ganpat kaka's register, as nftables writes it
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
    X "$n" sysctl -q -w net.ipv6.conf.all.disable_ipv6=1
  done
  # the society: Raghav's box and Kusum's PC on the gate's bridge
  ip -n "${P}gate" link add lan type bridge
  addr gate lan 192.168.1.1/24
  for n in raghav kusum; do
    cable "$n" eth0 gate "to-$n"
    ip -n "${P}gate" link set "to-$n" master lan up
  done
  addr raghav eth0 192.168.1.10/24
  addr kusum eth0 192.168.1.20/24
  # the gate's outside: the provider's shared address space (RFC 6598)
  cable gate wan provider lan
  addr gate wan 100.64.7.2/24
  addr provider lan 100.64.7.1/24
  # the provider's outside, Tanvi's server, Ekta's Wi-Fi: the internet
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
  cable ira eth0 ekta lan
  addr ira eth0 172.16.5.10/24
  addr ekta lan 172.16.5.1/24
  # who sends where
  for n in raghav kusum; do ip -n "$P$n" route add default via 192.168.1.1; done
  ip -n "${P}gate" route add default via 100.64.7.1
  ip -n "${P}provider" route add default via 198.51.100.1
  ip -n "${P}tanvi" route add default via 192.0.2.1
  ip -n "${P}ekta" route add default via 203.0.113.1
  ip -n "${P}ira" route add default via 172.16.5.1
  for n in gate provider net ekta; do X "$n" sysctl -q -w net.ipv4.ip_forward=1; done
  # the three gates
  if [ "${STRICT:-}" = 1 ]; then rules gate random; else rules gate ""; fi
  rules provider ""
  rules ekta ""
  # test keys for the hellos
  "$POUCH" genkey ira >"$LOGS/ira.key"
  "$POUCH" genkey raghav >"$LOGS/raghav.key"
  IRA_PUB=$("$POUCH" pubkey <"$LOGS/ira.key")
  RAGHAV_PUB=$("$POUCH" pubkey <"$LOGS/raghav.key")
}

# register ROUTER: its lines (UDP only), oldest first
register() {
  echo "--- $2's register (conntrack -L -p udp, in c11-$1)"
  X "$1" conntrack -L -p udp 2>/dev/null | sort -k4 || true
}
turned_away() {
  c=$(X "$1" nft list table ip gate | sed -n 's/.*counter packets \([0-9]*\) bytes \([0-9]*\) drop.*/\1 letters, \2 bytes/p')
  echo "$2 turned away at its own door: $c"
}
stun_server() { # the STUN server on both of Tanvi's addresses, in the background
  X tanvi "$POUCH" stun-server --on 192.0.2.50:3478 --on 192.0.2.51:3478 \
    --as "Tanvi's STUN server" >"$LOGS/stun-server.txt" 2>&1 &
  sleep 0.3
}
quiet() { # quiet NS: stop every program in that namespace
  pids=$(ip netns pids "$P$1" 2>/dev/null || true)
  [ -n "$pids" ] && kill $pids 2>/dev/null || true
  sleep 0.3
}
ask() { # ask WHO AS ARGS...: a STUN question from WHO's namespace
  n=$1 as=$2; shift 2
  X "$n" "$POUCH" stun --as "$as" "$@"
}

mode=${1:-}
[ "${2:-}" = --strict ] && STRICT=1
case $mode in
  down) down; exit 0 ;;
  up) up; echo "the lab is up (strict: ${STRICT:-0}); sudo sh ch11-nat/netns.sh down when done"; exit 0 ;;
esac
trap down EXIT INT TERM

case $mode in
  register)
    up; stun_server
    echo "--- Raghav's box asks Tanvi's server once, from port 51820"
    ask raghav "Raghav's box" --server 192.0.2.50:3478 --on 192.168.1.10:51820
    echo "--- Kusum's PC asks too, from the same port number 51820"
    ask kusum "Kusum's PC" --server 192.0.2.50:3478 --on 192.168.1.20:51820
    register gate "Ganpat kaka's gate"
    register provider "The provider's gate"
    echo "--- Tanvi's STUN server's log"; cat "$LOGS/stun-server.txt"
    ;;
  lifetime)
    up; stun_server
    X gate sysctl net.netfilter.nf_conntrack_udp_timeout net.netfilter.nf_conntrack_udp_timeout_stream
    line() { X gate conntrack -L -p udp -s 192.168.1.10 2>/dev/null | head -n 1; }
    watch() { # watch LIMIT: print the line's seconds-left every 10 s until it goes
      t=0
      while [ $t -le "$1" ]; do
        l=$(line)
        if [ -z "$l" ]; then echo "after $t s: the line is gone"; return; fi
        if [ $((t % 10)) = 0 ]; then
          a=; echo "$l" | grep -q ASSURED && a=", [ASSURED]"
          echo "after $t s: $(echo "$l" | awk '{print $3}') s left$a"
        fi
        sleep 1; t=$((t + 1))
      done
      echo "after $1 s: still there (stopped watching)"
    }
    echo "--- one question and its answer, then quiet"
    ask raghav "Raghav's box" --server 192.0.2.50:3478 --on 192.168.1.10:51820 | tail -n 1
    echo "the line: $(line)"
    watch 40
    echo "--- three questions, 1.5 s apart, from the same port, then quiet"
    for i in 1 2 3; do
      ask raghav "Raghav's box" --server 192.0.2.50:3478 --on 192.168.1.10:51820 | tail -n 1
      [ $i -lt 3 ] && sleep 1.5
    done
    echo "the line: $(line)"
    watch 130
    ;;
  first-letter)
    up
    X raghav "$POUCH" handshake --listen --on 192.168.1.10:51820 --key "$LOGS/raghav.key" \
      --peer-key "$IRA_PUB" --count 1 >"$LOGS/raghav.txt" 2>&1 &
    sleep 0.3
    echo "--- Ira, at the station on Ekta's Wi-Fi, writes to the press's outside address"
    X ira "$POUCH" handshake --on 172.16.5.10:51820 --peer 198.51.100.7:51820 \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" || true
    register ekta "Ekta's Wi-Fi box"
    register provider "The provider's gate"
    register gate "Ganpat kaka's gate"
    turned_away provider "The provider's gate"
    turned_away gate "Ganpat kaka's gate"
    echo "--- Raghav's box"; cat "$LOGS/raghav.txt"
    ;;
  quick-fix)
    up
    echo "--- Raghav's quick fix: a standing line at Ganpat kaka's gate for port 51820"
    X gate nft add chain ip gate in '{ type nat hook prerouting priority dstnat; }'
    X gate nft add rule ip gate in iifname wan udp dport 51820 dnat to 192.168.1.10
    X gate nft list chain ip gate in | grep dnat | sed 's/^[[:space:]]*/  /'
    X raghav "$POUCH" handshake --listen --on 192.168.1.10:51820 --key "$LOGS/raghav.key" \
      --peer-key "$IRA_PUB" --count 1 >"$LOGS/raghav.txt" 2>&1 &
    sleep 0.3
    echo "--- 1. Ira's hello from the provider's side of the society's cable (100.64.7.1)"
    X provider "$POUCH" handshake --on 100.64.7.1:51820 --peer 100.64.7.2:51820 \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" | grep -E '^Ira|answer'
    register gate "Ganpat kaka's gate"
    echo "--- Raghav's box"; cat "$LOGS/raghav.txt" | grep -E '^Raghav'
    echo "--- 2. Ira's hello from Ekta's Wi-Fi, to the press's outside address"
    quiet raghav
    X raghav "$POUCH" handshake --listen --on 192.168.1.10:51820 --key "$LOGS/raghav.key" \
      --peer-key "$IRA_PUB" --count 1 >"$LOGS/raghav2.txt" 2>&1 &
    sleep 0.3
    X ira "$POUCH" handshake --on 172.16.5.10:51820 --peer 198.51.100.7:51820 \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" 2>&1 | grep -E '^Ira|answer|error' || true
    turned_away provider "The provider's gate"
    echo "--- Raghav's box"; grep -E '^Raghav' "$LOGS/raghav2.txt"
    ;;
  stun)
    up; stun_server
    echo "--- Raghav's box asks both of Tanvi's addresses from port 51820 (strict: ${STRICT:-0})"
    ask raghav "Raghav's box" --server 192.0.2.50:3478 --server 192.0.2.51:3478 \
      --on 192.168.1.10:51820 --hex
    echo "--- Ira asks the same two, from Ekta's Wi-Fi"
    ask ira "Ira" --server 192.0.2.50:3478 --server 192.0.2.51:3478 --on 172.16.5.10:51820
    register gate "Ganpat kaka's gate"
    register provider "The provider's gate"
    echo "--- Tanvi's STUN server's log"; cat "$LOGS/stun-server.txt"
    echo "--- who the gates let in: Tanvi writes to Raghav's outside address, from 3478 and from 3479"
    X raghav "$POUCH" listen --on 192.168.1.10:51820 --count 1 >"$LOGS/listen.txt" 2>&1 &
    sleep 0.3
    quiet tanvi # Tanvi's own letters use the server's port
    mine=$(sed -n "s/.*Binding request ([0-9]* bytes) from \([0-9.:]*\);.*/\1/p" "$LOGS/stun-server.txt" | head -n 1)
    X tanvi "$POUCH" send --to "$mine" --from-port 3479 --as Tanvi "a letter from another counter" | head -n 1
    sleep 0.3
    turned_away provider "The provider's gate"
    X tanvi "$POUCH" send --to "$mine" --from-port 3478 --as Tanvi "a letter from the counter you asked" | head -n 1
    sleep 0.3
    turned_away provider "The provider's gate"
    echo "--- Raghav's box"; cat "$LOGS/listen.txt"
    ;;
  referee)
    up
    X tanvi "$POUCH" stun-server --on 192.0.2.50:3478 --as "Tanvi's STUN server" >"$LOGS/stun-server.txt" 2>&1 &
    sleep 0.3
    echo "--- stun-client $(dpkg-query -W -f '${Version}' stun-client 2>/dev/null) asks our server from Raghav's box, port 51820"
    X raghav timeout 20 stun 192.0.2.50 -v -p 51820 2>&1 || true
    echo "--- Tanvi's STUN server's log"; cat "$LOGS/stun-server.txt"
    ;;
  wall)
    up; stun_server
    echo "--- each side learns its outside address from Tanvi's server"
    ask raghav "Raghav's box" --server 192.0.2.50:3478 --on 192.168.1.10:51820 | tail -n 1
    ask ira "Ira" --server 192.0.2.50:3478 --on 172.16.5.10:51820 | tail -n 1
    echo "--- 1. Ira writes first, to 198.51.100.7:51820"
    X raghav "$POUCH" handshake --listen --on 192.168.1.10:51820 --key "$LOGS/raghav.key" \
      --peer-key "$IRA_PUB" --count 1 >"$LOGS/raghav.txt" 2>&1 &
    sleep 0.3
    X ira "$POUCH" handshake --on 172.16.5.10:51820 --peer 198.51.100.7:51820 \
      --key "$LOGS/ira.key" --peer-key "$RAGHAV_PUB" 2>&1 | grep -E '^Ira|answer|error' || true
    turned_away provider "The provider's gate"
    turned_away gate "Ganpat kaka's gate"
    echo "--- 2. on a freshly built lab, Raghav's box writes first, to 203.0.113.20:51820"
    up; stun_server
    ask raghav "Raghav's box" --server 192.0.2.50:3478 --on 192.168.1.10:51820 | tail -n 1
    ask ira "Ira" --server 192.0.2.50:3478 --on 172.16.5.10:51820 | tail -n 1
    X ira timeout 3 "$POUCH" listen --on 172.16.5.10:51820 --count 1 >"$LOGS/ira.txt" 2>&1 || true &
    sleep 0.3
    X raghav "$POUCH" send --to 203.0.113.20:51820 --from-port 51820 --as "Raghav's box" "Ira, can you hear me?" | head -n 1
    sleep 3
    turned_away ekta "Ekta's Wi-Fi box"
    echo "--- Ira's laptop got: $(grep -c 'got' "$LOGS/ira.txt" || true) letters"
    ;;
  *) sed -n '2,30p' "$0"; exit 1 ;;
esac
