#!/bin/sh
# Chapter 14's runs inside the lab VM: the family mesh. Chapter 13's
# machines (network namespaces, now c14-*), with more of the family:
#
#   the society: the press's PC 192.168.1.10, Kusum's PC .20 and Raghav's
#     laptop .30 (the kernel's WireGuard), IPv6 2001:db8:402::10/20/30,
#     behind Ganpat kaka's gate (ordinary; an IPv6 wall) and the
#     provider's gate (ordinary), outside 198.51.100.7
#   the station: Ira 172.16.5.10 and Manav .30 behind Ekta's box
#     (ordinary, outside 203.0.113.20; no IPv6 today)
#   the mobile network: Sudha's phone 10.20.0.5, 2001:db8:4::5, behind
#     the carrier's gate (strict, outside 198.51.100.70; an IPv6 wall)
#   Pune: Revati's laptop 192.168.0.4 behind her provider's gate
#     (strict, outside 203.0.113.80; no IPv6)
#   Tanvi's server 192.0.2.50 (and .51, 2001:db8:50::50): STUN on UDP
#     3478, the relay on TCP 443, the coordination server on TCP 8443
#
# From code/, as root:
#   sudo sh ch14-mesh/netns.sh mesh    # the whole family from invitations; who reaches whom; Sudha's photos; Ira moves
#   sudo sh ch14-mesh/netns.sh manav [no-approval]  # a coordinator that lies adds a fake member
#   sudo sh ch14-mesh/netns.sh up | down
# The private keys here are TEST KEYS from the book's fixed seed: never
# use them for anything real.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
LOGS=${LOGS:-/tmp/pouch-ch14}
P=c14-
NS="press kusum rlaptop gate provider net tanvi ekta ira manav mobile sudha pune revati"
[ "$(id -u)" = 0 ] || { echo "netns.sh: run it with sudo (namespaces and nftables need root)" >&2; exit 1; }
export POUCH_SEED=${POUCH_SEED:-20261213} POUCH_NOW=${POUCH_NOW:-1797120000}
X() { n=$1; shift; ip netns exec "$P$n" "$@"; }
COORD=192.0.2.50:8443
RELAY=192.0.2.50:443 RELAY_KEY=cftJolhKq83gqmb872Oczjt1Ed9ewzi7ibrbd5uLNTQ=

down() {
  for n in $NS; do
    pids=$(ip netns pids "$P$n" 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  sleep 0.3
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; done
}

cable() { ip link add "$2" netns "$P$1" type veth peer name "$4" netns "$P$3"; }
addr() { ip -n "$P$1" addr add "$3" dev "$2"; ip -n "$P$1" link set "$2" up; }
addr6() { ip -n "$P$1" -6 addr add "$3" dev "$2" nodad; }
bridge() { ip -n "$P$1" link add lan type bridge; }
join_lan() { # join_lan ROUTER NS DEV: a cable from NS's DEV to ROUTER's lan
  cable "$2" "$3" "$1" "to-$2$3"
  ip -n "$P$1" link set "to-$2$3" master lan up
}

# rules ROUTER FLAGS: the register, as in chapters 11 to 13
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
# wall6 ROUTER: chapter 12's IPv6 wall: no rewriting, replies only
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
  # the society
  bridge gate; addr gate lan 192.168.1.1/24; addr6 gate lan 2001:db8:402::1/64
  for n in press kusum rlaptop; do join_lan gate "$n" eth0; done
  addr press eth0 192.168.1.10/24; addr6 press eth0 2001:db8:402::10/64
  addr kusum eth0 192.168.1.20/24; addr6 kusum eth0 2001:db8:402::20/64
  addr rlaptop eth0 192.168.1.30/24; addr6 rlaptop eth0 2001:db8:402::30/64
  cable gate wan provider lan
  addr gate wan 100.64.7.2/24; addr6 gate wan 2001:db8:64::2/64
  addr provider lan 100.64.7.1/24; addr6 provider lan 2001:db8:64::1/64
  cable provider wan net to-provider
  addr provider wan 198.51.100.7/26; addr6 provider wan 2001:db8:7::7/64
  addr net to-provider 198.51.100.1/26; addr6 net to-provider 2001:db8:7::1/64
  # Tanvi
  cable tanvi eth0 net to-tanvi
  addr tanvi eth0 192.0.2.50/24
  ip -n "${P}tanvi" addr add 192.0.2.51/24 dev eth0
  addr6 tanvi eth0 2001:db8:50::50/64
  addr net to-tanvi 192.0.2.1/24; addr6 net to-tanvi 2001:db8:50::1/64
  # the station (no IPv6 today)
  cable ekta wan net to-ekta
  addr ekta wan 203.0.113.20/26
  addr net to-ekta 203.0.113.1/26
  bridge ekta; addr ekta lan 172.16.5.1/24
  join_lan ekta ira eth0; join_lan ekta manav eth0
  addr ira eth0 172.16.5.10/24
  addr manav eth0 172.16.5.30/24
  # the mobile network: the carrier's strict gate, IPv6 behind a wall
  cable mobile wan net to-mobile
  addr mobile wan 198.51.100.70/26; addr6 mobile wan 2001:db8:44::2/64
  addr net to-mobile 198.51.100.65/26; addr6 net to-mobile 2001:db8:44::1/64
  bridge mobile; addr mobile lan 10.20.0.1/24; addr6 mobile lan 2001:db8:4::1/64
  join_lan mobile sudha eth0
  addr sudha eth0 10.20.0.5/24; addr6 sudha eth0 2001:db8:4::5/64
  join_lan mobile ira eth1   # Ira's way onto the mobile network, down until she moves
  # Pune: Revati's provider's strict gate, no IPv6
  cable pune wan net to-pune
  addr pune wan 203.0.113.80/26
  addr net to-pune 203.0.113.65/26
  bridge pune; addr pune lan 192.168.0.1/24
  join_lan pune revati eth0
  addr revati eth0 192.168.0.4/24
  # routes
  for n in press kusum rlaptop; do
    ip -n "$P$n" route add default via 192.168.1.1
    ip -n "$P$n" -6 route add default via 2001:db8:402::1
  done
  ip -n "${P}gate" route add default via 100.64.7.1
  ip -n "${P}gate" -6 route add default via 2001:db8:64::1
  ip -n "${P}provider" route add default via 198.51.100.1
  ip -n "${P}provider" -6 route add 2001:db8:402::/64 via 2001:db8:64::2
  ip -n "${P}provider" -6 route add default via 2001:db8:7::1
  ip -n "${P}net" -6 route add 2001:db8:402::/64 via 2001:db8:7::7
  ip -n "${P}net" -6 route add 2001:db8:64::/64 via 2001:db8:7::7
  ip -n "${P}net" -6 route add 2001:db8:4::/64 via 2001:db8:44::2
  ip -n "${P}tanvi" route add default via 192.0.2.1
  ip -n "${P}tanvi" -6 route add default via 2001:db8:50::1
  ip -n "${P}ekta" route add default via 203.0.113.1
  ip -n "${P}mobile" route add default via 198.51.100.65
  ip -n "${P}mobile" -6 route add default via 2001:db8:44::1
  ip -n "${P}pune" route add default via 203.0.113.65
  for n in ira manav; do ip -n "$P$n" route add default via 172.16.5.1; done
  ip -n "${P}sudha" route add default via 10.20.0.1
  ip -n "${P}sudha" -6 route add default via 2001:db8:4::1
  ip -n "${P}revati" route add default via 192.168.0.1
  for n in gate provider net ekta mobile pune; do
    X "$n" sysctl -q -w net.ipv4.ip_forward=1
    X "$n" sysctl -q -w net.ipv6.conf.all.forwarding=1
  done
  # the gates
  rules gate ""; rules provider ""; rules ekta ""
  rules mobile random; rules pune random
  wall6 gate; wall6 mobile
}

# Ira moves from the station's Wi-Fi to the mobile network
move_ira() {
  ip -n "${P}ira" link set eth0 down
  ip -n "${P}ira" addr flush dev eth0
  addr ira eth1 10.20.0.10/24; addr6 ira eth1 2001:db8:4::10/64
  ip -n "${P}ira" route replace default via 10.20.0.1
  ip -n "${P}ira" -6 route add default via 2001:db8:4::1
}

genkey() { "$POUCH" genkey "$1" >"$LOGS/$1.key"; }
pub() { "$POUCH" pubkey <"$LOGS/$1.key"; }

servers() { # Tanvi's STUN server, relay and coordination server
  X tanvi "$POUCH" stun-server --on 192.0.2.50:3478 --on 192.0.2.51:3478 --on '[2001:db8:50::50]:3478' \
    --as "Tanvi's STUN server" >"$LOGS/stun-server.txt" 2>&1 &
  X tanvi "$POUCH" relay-server --on "$RELAY" --key "$HERE/tanvi.key" >"$LOGS/relay.txt" 2>&1 &
  genkey tanvi-coord
  echo "tanvi# pouch coord-server --on $COORD --key tanvi-coord.key --rules ch14-mesh/rules.txt --admin-invite press-pc,raghav,10.9.0.2 $*"
  X tanvi "$POUCH" coord-server --on "$COORD" --key "$LOGS/tanvi-coord.key" --rules "$HERE/rules.txt" \
    --admin-invite press-pc,raghav,10.9.0.2 \
    --stun 192.0.2.50:3478 --stun 192.0.2.51:3478 --stun '[2001:db8:50::50]:3478' \
    --relay "$RELAY" --relay-key "$RELAY_KEY" --save "$LOGS/register.txt" "$@" \
    >"$LOGS/coord.txt" 2>&1 &
  sleep 0.5
}

# join NS NAME [--kind kernel]: the device makes its key, joins with the
# invitation in $LOGS/NAME.code, and the admin approves it after checking
# the key the device shows
join() {
  _ns=$1 _name=$2; shift 2
  genkey "$_name"
  echo "$_name# pouch join \$(cat $_name.code) --key $_name.key --save $_name.coord $*"
  X "$_ns" "$POUCH" join "$(cat "$LOGS/$_name.code")" --key "$LOGS/$_name.key" --save "$LOGS/$_name.coord" "$@" |
    tee "$LOGS/$_name.join"
}
invite() { # invite NAME OWNER: the admin, on the press's PC
  echo "press# pouch invite $1 $2 --coord press-pc.coord --key press-pc.key"
  X press "$POUCH" invite "$1" "$2" --coord "$LOGS/press-pc.coord" --key "$LOGS/press-pc.key" >"$LOGS/$1.code"
  echo "  $(cat "$LOGS/$1.code") ($(tr -d '\n' <"$LOGS/$1.code" | wc -c) characters)"
}
approve() {
  _shown=$(sed -n 's/.*my public key \([^;]*\);.*/\1/p' "$LOGS/$1.join" | cut -c1-8)
  echo "press# pouch approve $1 --coord press-pc.coord --key press-pc.key --expect $_shown"
  X press "$POUCH" approve "$1" --coord "$LOGS/press-pc.coord" --key "$LOGS/press-pc.key" --expect "$_shown"
}

card() { # card NS DEV ADDR
  for _ in $(seq 1 50); do
    ip -n "$P$1" link show "$2" >/dev/null 2>&1 && break
    sleep 0.1
  done
  X "$1" sysctl -q -w "net.ipv6.conf.$2.disable_ipv6=1" || true
  ip -n "$P$1" addr add "$3" dev "$2"
  ip -n "$P$1" link set "$2" mtu 1420 up
}
mesh_up() { # mesh_up NS NAME FOR [FLAGS]: pouch up from the register alone
  _ns=$1 _name=$2 _for=$3; shift 3
  echo "$_name# pouch up --on [::]:51820 --coord $_name.coord --key $_name.key --name pouch0 $*"
  ip netns exec "$P$_ns" "$POUCH" up --on '[::]:51820' --coord "$LOGS/$_name.coord" --key "$LOGS/$_name.key" \
    --name pouch0 --for "$_for" "$@" >"$LOGS/$_name.txt" 2>&1 &
  card "$_ns" pouch0 "$(sed -n 's/^address //p' "$LOGS/$_name.coord")/24"
}
kernel_up() { # Raghav's laptop: the kernel's WireGuard, configured from the register
  echo "raghav-laptop# pouch conf --wg --coord raghav-laptop.coord --key raghav-laptop.key --port 51820 --endpoint [2001:db8:402::30]:51820 --endpoint 192.168.1.30:51820 | wg setconf wg0 /dev/stdin"
  X rlaptop ip link add wg0 type wireguard
  X rlaptop "$POUCH" conf --wg --coord "$LOGS/raghav-laptop.coord" --key "$LOGS/raghav-laptop.key" --port 51820 \
    --endpoint '[2001:db8:402::30]:51820' --endpoint 192.168.1.30:51820 |
    tee "$LOGS/raghav-laptop.conf" | X rlaptop wg setconf wg0 /dev/stdin
  ip -n "${P}rlaptop" addr add 10.9.0.6/24 dev wg0
  ip -n "${P}rlaptop" link set wg0 mtu 1420 up
}

# pair FROM-NS FROM TO-NAME TO-ADDR: four pings, the summary in one line
pair() {
  _out=$(X "$1" ping -c 4 -i 0.3 -W 2 "$4" 2>&1 | grep -E 'transmitted|rtt' | tr '\n' ' ')
  _got=$(echo "$_out" | sed -n 's/.* \([0-9]*\) received.*/\1/p')
  _avg=$(echo "$_out" | sed -n 's#.*= [0-9.]*/\([0-9.]*\)/.*#\1#p')
  printf '%-14s -> %-14s %s of 4 back, average %s ms\n' "$2" "$3" "$_got" "${_avg:--}"
}
ways() { # each device's own words for how it reaches each peer, before the move
  for n in press-pc ira-laptop kusum-pc revati-laptop sudha-phone; do
    awk -v n="$n" '$1 < 30 && $3 == n":" && $4 ~ /:$/ && ($5 ~ /^(direct|no)/ || $6 == "knocks,") { sub(/^ *[0-9.]+ s  /, ""); print }' \
      "$LOGS/$n.txt"
  done
}

photos() { # Sudha's phone puts three photos in the press's photo folder
  mkdir -p "$LOGS/folder" "$LOGS/phone"
  X press python3 "$HERE/photo-folder.py" "$LOGS/folder" 10.9.0.2 8081 >/dev/null 2>&1 &
  sleep 0.8
  _i=0
  for f in diwali-1.jpg diwali-2.jpg rangoli.jpg; do
    _i=$((_i + 1))
    python3 -c "import random,sys; random.seed($_i); n=[3145728,2621440,2097152][$_i-1]; sys.stdout.buffer.write(bytes(random.getrandbits(8) for _ in range(n)))" >"$LOGS/phone/$f"
    echo "sudha# curl -s -H 'Expect:' -T $f http://10.9.0.2:8081/$f"
    X sudha curl -s -H 'Expect:' -T "$LOGS/phone/$f" -w "  %{size_upload} bytes in %{time_total} s\n" -o /dev/null \
      "http://10.9.0.2:8081/$f" || echo "  curl failed"
  done
  echo "--- sha256, on the phone and in the press's folder"
  for f in diwali-1.jpg diwali-2.jpg rangoli.jpg; do
    echo "  $f phone:  $(sha256sum <"$LOGS/phone/$f" | cut -c1-16)...  folder: $(sha256sum <"$LOGS/folder/$f" 2>/dev/null | cut -c1-16)..."
  done
}

mode=${1:-}
case $mode in
  down) down; exit 0 ;;
  up) up; echo "the lab is up; sudo sh ch14-mesh/netns.sh down when done"; exit 0 ;;
esac
trap down EXIT INT TERM

case $mode in
  mesh)
    up; servers
    echo "--- 1. the first invitation, from Tanvi's server's log, to Raghav for the press's PC"
    grep 'first invitation' "$LOGS/coord.txt" | sed 's/^ *[0-9.]* s  //'
    sed -n 's/.*for the admin.s device press-pc: //p' "$LOGS/coord.txt" >"$LOGS/press-pc.code"
    join press press-pc
    echo "--- 2. Raghav invites the family; each device joins; he approves each one"
    for d in "ira ira-laptop ira" "kusum kusum-pc kusum" "revati revati-laptop revati" "sudha sudha-phone sudha"; do
      set -- $d
      invite "$2" "$3"; join "$1" "$2"; approve "$2"
    done
    invite raghav-laptop raghav; join rlaptop raghav-laptop --kind kernel; approve raghav-laptop
    echo "--- the same invitation a second time"
    X ira "$POUCH" join "$(cat "$LOGS/ira-laptop.code")" --key "$LOGS/ira-laptop.key" --save "$LOGS/again.coord" 2>&1 || true
    echo "--- 3. every device up from the register alone (no peers typed)"
    mesh_up press press-pc 75
    mesh_up kusum kusum-pc 75
    mesh_up ira ira-laptop 75
    mesh_up revati revati-laptop 75
    mesh_up sudha sudha-phone 75
    kernel_up
    cat "$LOGS/raghav-laptop.conf" | sed 's/^PrivateKey = .*/PrivateKey = (raghav-laptop.key, a test key)/'
    sleep 7
    echo "--- 4. who reaches whom: four pings each (the first may start the handshake)"
    pair ira ira-laptop press-pc 10.9.0.2
    pair ira ira-laptop kusum-pc 10.9.0.3
    pair ira ira-laptop revati-laptop 10.9.0.4
    pair ira ira-laptop raghav-laptop 10.9.0.6
    pair press press-pc kusum-pc 10.9.0.3
    pair press press-pc revati-laptop 10.9.0.4
    pair press press-pc raghav-laptop 10.9.0.6
    pair kusum kusum-pc press-pc 10.9.0.2
    pair rlaptop raghav-laptop kusum-pc 10.9.0.3
    pair revati revati-laptop press-pc 10.9.0.2
    echo "--- the second round, every handshake done"
    pair ira ira-laptop press-pc 10.9.0.2
    pair ira ira-laptop kusum-pc 10.9.0.3
    pair ira ira-laptop revati-laptop 10.9.0.4
    pair press press-pc kusum-pc 10.9.0.3
    pair press press-pc revati-laptop 10.9.0.4
    pair press press-pc raghav-laptop 10.9.0.6
    pair rlaptop raghav-laptop press-pc 10.9.0.2
    pair rlaptop raghav-laptop kusum-pc 10.9.0.3
    pair revati revati-laptop ira-laptop 10.9.0.1
    echo "--- each device's own words"
    ways
    echo "--- 5. Sudha's phone: the rules"
    pair sudha sudha-phone press-pc 10.9.0.2
    pair sudha sudha-phone kusum-pc 10.9.0.3
    grep -h "dropped counter" "$LOGS/press-pc.txt" | head -n 1
    grep -h "no peer.s AllowedIPs" "$LOGS/sudha-phone.txt" | head -n 1
    echo "--- 6. Sudha's photos go home"
    photos
    echo "--- the kernel's WireGuard on Raghav's laptop (wg show wg0)"
    X rlaptop wg show wg0 | grep -E 'peer|endpoint|latest|transfer'
    echo "--- 7. Ira moves to the mobile network"
    move_ira
    sleep 8
    pair ira ira-laptop press-pc 10.9.0.2
    pair ira ira-laptop kusum-pc 10.9.0.3
    pair ira ira-laptop revati-laptop 10.9.0.4
    echo "--- what Tanvi's server holds (register.txt)"
    cat "$LOGS/register.txt"
    sleep 30
    for n in press-pc ira-laptop kusum-pc revati-laptop sudha-phone; do
      echo "--- $n's pouch"
      cat "$LOGS/$n.txt"
    done
    echo "--- Tanvi's coordination server's log"
    cat "$LOGS/coord.txt"
    echo "--- Tanvi's relay's log"
    cat "$LOGS/relay.txt"
    ;;
  manav)
    up
    genkey manav; cp "$LOGS/manav.key" "$LOGS/revati-tablet.key"
    _bad="revati-tablet,revati,10.9.0.7,$(pub manav)"
    servers --bad-add "$_bad"
    echo "--- the press joins; Raghav invites Ira; both approved"
    sed -n 's/.*for the admin.s device press-pc: //p' "$LOGS/coord.txt" >"$LOGS/press-pc.code"
    join press press-pc >/dev/null
    invite ira-laptop ira >/dev/null; join ira ira-laptop >/dev/null; approve ira-laptop
    # Manav's own state file, typed by hand: he is the fake member
    sed -e 's/^name .*/name revati-tablet/' -e 's/^owner .*/owner revati/' -e 's/^address .*/address 10.9.0.7/' \
      "$LOGS/ira-laptop.coord" >"$LOGS/revati-tablet.coord"
    _fix=""; [ "${2:-}" = no-approval ] && _fix=--quick-fix-no-approval
    mesh_up press press-pc 30
    mesh_up ira ira-laptop 30 $_fix
    mesh_up manav revati-tablet 30 --quick-fix-no-approval
    sleep 6
    echo "--- Manav's laptop, as revati-tablet, pings Ira's laptop"
    pair manav revati-tablet ira-laptop 10.9.0.1
    pair manav revati-tablet ira-laptop 10.9.0.1
    echo "--- Ira's pouch"
    cat "$LOGS/ira-laptop.txt"
    echo "--- Tanvi's coordination server's log"
    cat "$LOGS/coord.txt"
    ;;
  *) sed -n '18,22p' "$0"; exit 1 ;;
esac
