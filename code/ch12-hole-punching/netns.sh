#!/bin/sh
# Chapter 12's runs inside the lab VM: hole punching through chapter 11's
# two gates. The same eight machines (network namespaces, now c12-*):
#
#   Raghav's box 192.168.1.10 ┐
#   Kusum's PC   192.168.1.20 ┴ Ganpat kaka's gate: lan 192.168.1.1,
#        wan 100.64.7.2 ── the provider's gate: 100.64.7.1, out 198.51.100.7
#        ── the internet (c12-net: 198.51.100.1, 192.0.2.1, 203.0.113.1)
#   Tanvi's server: 192.0.2.50 and 192.0.2.51: STUN on port 3478 (both),
#        the meeting point on 192.0.2.50 port 3479
#   Ekta's Wi-Fi box: out 203.0.113.20, lan 172.16.5.1 ── Ira 172.16.5.10
#
# and, for the IPv6 run, every machine also has an IPv6 address from the
# documentation range (RFC 3849): no address rewriting, but Ganpat kaka's
# gate and Ekta's box keep a stateful wall (nftables, table ip6 wall).
#
# Every gate is nftables `masquerade` (it keeps a port when it is free)
# and turns away whatever arrives from outside without a line in its
# register (conntrack), counting it. STRICT=provider makes the provider's
# gate `masquerade random` (a new random port for every new
# destination); STRICT=both makes Ekta's box the same.
# From code/, as root:
#   sudo sh ch12-hole-punching/netns.sh punch [STRICT]   # STUN, the meeting point, the knocks
#   sudo sh ch12-hole-punching/netns.sh tunnel           # the same, then pouch's tunnel and a ping
#   sudo sh ch12-hole-punching/netns.sh door CONF QUIET  # ping, QUIET s of quiet, ping (ira*.conf)
#   sudo sh ch12-hole-punching/netns.sh kernel           # the kernel's WireGuard as Raghav's box, it starts
#   sudo sh ch12-hole-punching/netns.sh kernel-pouch-starts  # the same, pouch starts
#   sudo sh ch12-hole-punching/netns.sh one-punch GAP    # Raghav's quick fix: one knock each, GAP s apart
#   sudo sh ch12-hole-punching/netns.sh matrix TRIALS    # ordinary/strict, every pair, TRIALS times
#   sudo sh ch12-hole-punching/netns.sh ipv6             # no rewriting, a wall that still needs a knock
#   sudo sh ch12-hole-punching/netns.sh up [STRICT]      # build the lab and leave it up
#   sudo sh ch12-hole-punching/netns.sh down
# The private keys here are TEST KEYS from the book's fixed seed: never
# use them for anything real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
LOGS=${LOGS:-/tmp/pouch-ch12}
P=c12-
NS="raghav kusum gate provider net tanvi ekta ira"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces and nftables need root)" >&2; exit 1; }
export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
X() { n=$1; shift; ip netns exec "$P$n" "$@"; }
STUN1=192.0.2.50:3478 STUN2=192.0.2.51:3478 MEET=192.0.2.50:3479
STUN6=[2001:db8:50::50]:3478 MEET6=[2001:db8:50::50]:3479
IRA_ON=172.16.5.10:51820 RAGHAV_ON=192.168.1.10:51820
IRA_ON6=[2001:db8:5::10]:51820 RAGHAV_ON6=[2001:db8:402::10]:51820
IRA_PUB=CkrMVJkrRerZ1RM69xMMghQiwAQ7CVUVJ3q1Mht/mlk=

down() {
  for n in $NS; do
    pids=$(ip netns pids "$P$n" 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  sleep 0.3
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; done
  rm -f /etc/wireguard/c12-*.key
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

# wall6 ROUTER: IPv6, no rewriting; only replies to letters that went out
wall6() {
  X "$1" nft -f - <<NFT
table ip6 wall {
  chain through {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname "lan" accept
    meta l4proto ipv6-icmp accept
    counter comment "turned away"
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
  cable ira eth0 ekta lan
  addr ira eth0 172.16.5.10/24
  addr ekta lan 172.16.5.1/24
  for n in raghav kusum; do ip -n "$P$n" route add default via 192.168.1.1; done
  ip -n "${P}gate" route add default via 100.64.7.1
  ip -n "${P}provider" route add default via 198.51.100.1
  ip -n "${P}tanvi" route add default via 192.0.2.1
  ip -n "${P}ekta" route add default via 203.0.113.1
  ip -n "${P}ira" route add default via 172.16.5.1
  for n in gate provider net ekta; do
    X "$n" sysctl -q -w net.ipv4.ip_forward=1
    X "$n" sysctl -q -w net.ipv6.conf.all.forwarding=1
  done
  # IPv6 (RFC 3849 documentation addresses): every machine its own
  addr6 raghav eth0 2001:db8:402::10/64
  addr6 kusum eth0 2001:db8:402::20/64
  addr6 gate lan 2001:db8:402::1/64
  addr6 gate wan 2001:db8:64::2/64
  addr6 provider lan 2001:db8:64::1/64
  addr6 provider wan 2001:db8:7::7/64
  addr6 net to-provider 2001:db8:7::1/64
  addr6 tanvi eth0 2001:db8:50::50/64
  addr6 net to-tanvi 2001:db8:50::1/64
  addr6 ekta wan 2001:db8:20::20/64
  addr6 net to-ekta 2001:db8:20::1/64
  addr6 ira eth0 2001:db8:5::10/64
  addr6 ekta lan 2001:db8:5::1/64
  for n in raghav kusum; do ip -n "$P$n" -6 route add default via 2001:db8:402::1; done
  ip -n "${P}gate" -6 route add default via 2001:db8:64::1
  ip -n "${P}provider" -6 route add 2001:db8:402::/64 via 2001:db8:64::2
  ip -n "${P}provider" -6 route add default via 2001:db8:7::1
  ip -n "${P}net" -6 route add 2001:db8:402::/64 via 2001:db8:7::7
  ip -n "${P}net" -6 route add 2001:db8:64::/64 via 2001:db8:7::7
  ip -n "${P}net" -6 route add 2001:db8:5::/64 via 2001:db8:20::20
  ip -n "${P}tanvi" -6 route add default via 2001:db8:50::1
  ip -n "${P}ekta" -6 route add default via 2001:db8:20::1
  ip -n "${P}ira" -6 route add default via 2001:db8:5::1
  # the gates
  rules gate ""
  if [ "${STRICT:-}" = provider ] || [ "${STRICT:-}" = both ]; then rules provider random; else rules provider ""; fi
  if [ "${STRICT:-}" = both ]; then rules ekta random; else rules ekta ""; fi
  wall6 gate
  wall6 ekta
}

register() { # register ROUTER NAME [ipv6]
  echo "--- $2's register (conntrack -L -p udp${3:+ -f ipv6}, in c12-$1)"
  if [ -n "${3:-}" ]; then X "$1" conntrack -L -f ipv6 -p udp 2>/dev/null | sort -k4 || true
  else X "$1" conntrack -L -p udp 2>/dev/null | sort -k4 || true; fi
}
turned_away() {
  c=$(X "$1" nft list table ip gate | sed -n 's/.*counter packets \([0-9]*\) bytes \([0-9]*\) drop.*/\1 letters, \2 bytes/p')
  echo "$2 turned away at its own door: $c"
}
turned_away6() {
  c=$(X "$1" nft list table ip6 wall | sed -n 's/.*counter packets \([0-9]*\) bytes \([0-9]*\) comment.*/\1 letters, \2 bytes/p')
  echo "$2's IPv6 wall turned away: $c"
}
servers() { # Tanvi's STUN server (both addresses, and IPv6) and her meeting point
  X tanvi "$POUCH" stun-server --on "$STUN1" --on "$STUN2" --on "$STUN6" \
    --as "Tanvi's STUN server" >"$LOGS/stun-server.txt" 2>&1 &
  X tanvi "$POUCH" meet-server --on "$MEET" --as "Tanvi's meeting point" >"$LOGS/meet.txt" 2>&1 &
  X tanvi "$POUCH" meet-server --on "$MEET6" --as "Tanvi's meeting point" >"$LOGS/meet6.txt" 2>&1 &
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
  echo "$_n# pouch up --config ch12-hole-punching/$_conf --name pouch0 $*"
  ip netns exec "$P$_n" "$POUCH" up --config "$HERE/$_conf" --name pouch0 --for "$_for" "$@" \
    >"$LOGS/$_log" 2>&1 &
  card "$_n" pouch0 "$(addr_of "$_conf")" 1420
}
both_punch() { # both_punch [FLAGS for both]: Raghav's box first, Ira half a second later
  echo "raghav# pouch punch --on $RAGHAV_ON --stun $STUN1 --stun $STUN2 --meet $MEET --as Raghav --with Ira $*"
  X raghav "$POUCH" punch --on "$RAGHAV_ON" --stun "$STUN1" --stun "$STUN2" --meet "$MEET" \
    --as Raghav --with Ira "$@" >"$LOGS/raghav.txt" 2>&1 &
  _r=$!
  sleep 0.5
  echo "ira# pouch punch --on $IRA_ON --stun $STUN1 --stun $STUN2 --meet $MEET --as Ira --with Raghav $*"
  X ira "$POUCH" punch --on "$IRA_ON" --stun "$STUN1" --stun "$STUN2" --meet "$MEET" \
    --as Ira --with Raghav "$@" >"$LOGS/ira.txt" 2>&1 || true
  wait $_r || true
}
pings() { # pings NS COUNT TO [ping flags]: a short ping, its summary lines
  _n=$1 _c=$2 _to=$3; shift 3
  echo "$_n# ping -c $_c $* $_to"
  X "$_n" ping -c "$_c" -W 2 "$@" "$_to" 2>&1 | grep -E 'bytes from|transmitted' || true
}

mode=${1:-}
case $mode in
  down) down; exit 0 ;;
  up) STRICT=${2:-} up; echo "the lab is up (strict: ${2:-none}); sudo sh ch12-hole-punching/netns.sh down when done"; exit 0 ;;
esac
trap down EXIT INT TERM

case $mode in
  punch)
    STRICT=${2:-}; up; servers
    echo "--- the gates: Ganpat kaka's ordinary; the provider's $([ -n "$STRICT" ] && echo strict || echo ordinary); Ekta's $([ "$STRICT" = both ] && echo strict || echo ordinary)"
    both_punch
    echo "--- Raghav's box"; cat "$LOGS/raghav.txt"
    echo "--- Ira"; cat "$LOGS/ira.txt"
    register gate "Ganpat kaka's gate"
    register provider "The provider's gate"
    register ekta "Ekta's Wi-Fi box"
    turned_away provider "The provider's gate"
    turned_away ekta "Ekta's Wi-Fi box"
    echo "--- Tanvi's meeting point's log"; cat "$LOGS/meet.txt"
    ;;
  tunnel)
    up; servers
    pouch_up raghav raghav.txt raghav.conf 20 --on "$RAGHAV_ON" --stun "$STUN1" --stun "$STUN2" --meet "$MEET"
    sleep 0.5
    pouch_up ira ira.txt ira.conf 20 --who Ira --on "$IRA_ON" --stun "$STUN1" --stun "$STUN2" --meet "$MEET"
    sleep 5
    pings ira 3 10.9.0.2 -i 0.5
    sleep 1
    register gate "Ganpat kaka's gate"
    register provider "The provider's gate"
    register ekta "Ekta's Wi-Fi box"
    echo "--- Ira's pouch"; cat "$LOGS/ira.txt"
    echo "--- Raghav's pouch"; cat "$LOGS/raghav.txt"
    echo "--- Tanvi's meeting point's log"; cat "$LOGS/meet.txt"
    ;;
  door)
    conf=${2:-ira.conf} quiet=${3:-140}
    up; servers
    pouch_up raghav raghav.txt raghav.conf $((quiet + 25)) --on "$RAGHAV_ON" --stun "$STUN1" --meet "$MEET"
    sleep 0.5
    pouch_up ira ira.txt "$conf" $((quiet + 25)) --who Ira --on "$IRA_ON" --stun "$STUN1" --meet "$MEET"
    sleep 5
    pings ira 5 10.9.0.2 -i 0.5
    echo "--- quiet for $quiet s"
    t=0
    while [ $t -lt "$quiet" ]; do
      sleep 10; t=$((t + 10))
      l=$(X provider conntrack -L -p udp -d 203.0.113.20 2>/dev/null | head -n 1)
      if [ $((t % 30)) = 0 ] || [ $t = "$quiet" ]; then
        if [ -n "$l" ]; then echo "after $t s: the provider's line for Ira: $(echo "$l" | awk '{print $3}') s left"
        else echo "after $t s: the provider's line for Ira: gone"; fi
      fi
    done
    pings ira 3 10.9.0.2 -i 0.5
    sleep 2
    echo "--- Ira's pouch, from the first ping on"
    sed -n '/knocked/,$p' "$LOGS/ira.txt" | grep -v '^ *[0-9.]* s  *if no letter 2' || true
    echo "--- Raghav's pouch, its last lines"; tail -n 6 "$LOGS/raghav.txt"
    turned_away provider "The provider's gate"
    ;;
  kernel)
    # Raghav's box runs the kernel's WireGuard; it starts the handshake
    up; servers
    sed -n 's/^PrivateKey = //p' "$HERE/raghav.conf" >/etc/wireguard/c12-raghav.key
    chmod 600 /etc/wireguard/c12-raghav.key
    echo "raghav# pouch punch --on $RAGHAV_ON --stun $STUN1 --meet $MEET --as Raghav --with Ira --knocks 0"
    X raghav "$POUCH" punch --on "$RAGHAV_ON" --stun "$STUN1" --meet "$MEET" --as Raghav --with Ira \
      --knocks 0 >"$LOGS/raghav-meet.txt" 2>&1 &
    _r=$!
    sleep 0.5
    pouch_up ira ira.txt ira.conf 75 --who Ira --on "$IRA_ON" --stun "$STUN1" --meet "$MEET"
    wait $_r
    ira_out=$(sed -n 's/.*Ira is at //p' "$LOGS/raghav-meet.txt")
    X raghav ip link add wg0 type wireguard
    X raghav ip addr add 10.9.0.2/24 dev wg0
    X raghav ip link set wg0 mtu 1420 up
    echo "raghav# wg set wg0 listen-port 51820 private-key /etc/wireguard/c12-raghav.key peer $IRA_PUB endpoint $ira_out allowed-ips 10.9.0.1/32 persistent-keepalive 25"
    X raghav wg set wg0 listen-port 51820 private-key /etc/wireguard/c12-raghav.key peer "$IRA_PUB" \
      endpoint "$ira_out" allowed-ips 10.9.0.1/32 persistent-keepalive 25
    sleep 6
    pings ira 3 10.9.0.2 -i 0.5
    pings raghav 3 10.9.0.1 -i 0.5
    echo "--- quiet for 55 s"
    sleep 55
    echo "raghav# wg show wg0"; X raghav wg show wg0 | sed 's/^/  /'
    echo "--- Raghav's box (pouch punch, then the kernel)"; cat "$LOGS/raghav-meet.txt"
    echo "--- Ira's pouch"; cat "$LOGS/ira.txt"
    register provider "The provider's gate"
    ;;
  kernel-pouch-starts)
    # the kernel's WireGuard as Raghav's box again, with no endpoint and
    # no keepalive: pouch punch knocks from its port, exits, and the
    # kernel takes the port; Ira's pouch writes letter 1
    up; servers
    sed -n 's/^PrivateKey = //p' "$HERE/raghav.conf" >/etc/wireguard/c12-raghav.key
    chmod 600 /etc/wireguard/c12-raghav.key
    echo "raghav# pouch punch --on $RAGHAV_ON --stun $STUN1 --meet $MEET --as Raghav --with Ira"
    X raghav "$POUCH" punch --on "$RAGHAV_ON" --stun "$STUN1" --meet "$MEET" --as Raghav --with Ira \
      >"$LOGS/raghav-meet.txt" 2>&1 &
    _r=$!
    sleep 0.5
    pouch_up ira ira.txt ira.conf 25 --who Ira --on "$IRA_ON" --stun "$STUN1" --meet "$MEET"
    wait $_r
    X raghav ip link add wg0 type wireguard
    X raghav ip addr add 10.9.0.2/24 dev wg0
    X raghav ip link set wg0 mtu 1420 up
    echo "raghav# wg set wg0 listen-port 51820 private-key /etc/wireguard/c12-raghav.key peer $IRA_PUB allowed-ips 10.9.0.1/32"
    X raghav wg set wg0 listen-port 51820 private-key /etc/wireguard/c12-raghav.key peer "$IRA_PUB" \
      allowed-ips 10.9.0.1/32
    sleep 1
    pings ira 3 10.9.0.2 -i 0.5
    pings raghav 3 10.9.0.1 -i 0.5
    echo "raghav# wg show wg0"; X raghav wg show wg0 | sed 's/^/  /'
    echo "--- Raghav's box (pouch punch, then the kernel)"; cat "$LOGS/raghav-meet.txt"
    echo "--- Ira's pouch"; cat "$LOGS/ira.txt"
    ;;
  one-punch)
    gap=${2:-35}
    up; servers
    echo "--- Raghav's quick fix: one knock each, no meeting point; Ira's $gap s after Raghav's"
    X raghav "$POUCH" punch --on "$RAGHAV_ON" --peer 203.0.113.20:51820 --as Raghav --with Ira \
      --knocks 1 --linger $(( (gap + 3) * 1000 )) >"$LOGS/raghav.txt" 2>&1 &
    _r=$!
    sleep "$gap"
    X ira "$POUCH" punch --on "$IRA_ON" --peer 198.51.100.7:51820 --as Ira --with Raghav \
      --knocks 1 --linger 2000 >"$LOGS/ira.txt" 2>&1 || true
    wait $_r || true
    echo "--- Raghav's box"; grep -E 'knock|got' "$LOGS/raghav.txt"
    echo "--- Ira"; grep -E 'knock|got' "$LOGS/ira.txt"
    turned_away provider "The provider's gate"
    turned_away ekta "Ekta's Wi-Fi box"
    ;;
  matrix)
    trials=${2:-3}
    for kind in ordinary provider both; do
      i=1
      while [ $i -le "$trials" ]; do
        STRICT=$kind; [ $kind = ordinary ] && STRICT=
        up; servers
        both_punch >/dev/null
        e=$([ $kind = both ] && echo strict || echo ordinary)
        pv=$([ $kind = ordinary ] && echo ordinary || echo strict)
        ri=$(sed -n 's/.*heard \([0-9]*\) knocks from Ira.*/\1/p' "$LOGS/raghav.txt")
        ir=$(sed -n 's/.*heard \([0-9]*\) knocks from Raghav.*/\1/p' "$LOGS/ira.txt")
        v=$(grep -c 'a new line for every destination' "$LOGS/raghav.txt" || true)
        echo "Ekta's box $e, the provider's $pv, trial $i: Ira's knocks in: $ri of 15; Raghav's knocks in: $ir of 15; STUN said strict: $([ "$v" -gt 0 ] && echo yes || echo no)"
        i=$((i + 1))
      done
    done
    ;;
  ipv6)
    up; servers
    echo "--- 1. Ira writes first to Raghav's box's IPv6 address, three knocks; nobody inside wrote to her"
    X raghav "$POUCH" listen --on "$RAGHAV_ON6" --count 1 >"$LOGS/listen6.txt" 2>&1 &
    sleep 0.3
    X ira "$POUCH" punch --on "$IRA_ON6" --peer "$RAGHAV_ON6" --as Ira --with Raghav --knocks 3 \
      --linger 2000 2>&1 | grep -E 'knock|got' || true
    turned_away6 gate "Ganpat kaka's gate"
    echo "--- Raghav's box"; cat "$LOGS/listen6.txt"
    X raghav pkill -f "pouch listen" 2>/dev/null || true
    sleep 0.3
    echo "--- 2. both through the meeting point, over IPv6, then the tunnel"
    pouch_up raghav raghav.txt raghav.conf 20 --on "$RAGHAV_ON6" --stun "$STUN6" --meet "$MEET6"
    sleep 0.5
    pouch_up ira ira.txt ira.conf 20 --who Ira --on "$IRA_ON6" --stun "$STUN6" --meet "$MEET6"
    sleep 5
    pings ira 3 10.9.0.2 -i 0.5
    sleep 1
    register gate "Ganpat kaka's gate" 6
    register ekta "Ekta's Wi-Fi box" 6
    turned_away6 gate "Ganpat kaka's gate"
    echo "--- Ira's pouch"; cat "$LOGS/ira.txt"
    echo "--- Raghav's pouch"; cat "$LOGS/raghav.txt"
    echo "--- Tanvi's meeting point's log"; cat "$LOGS/meet6.txt"
    ;;
  *) sed -n '2,34p' "$0"; exit 1 ;;
esac
