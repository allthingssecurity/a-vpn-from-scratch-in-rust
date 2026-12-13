#!/bin/sh
# Chapter 9's runs inside the lab VM: Ira on the move, cryptokey routing,
# all traffic or just home, DNS, the MTU, the config file and the speed.
# Five machines (network namespaces) and three streets:
#   the station Wi-Fi 192.0.2.0/24: Ira's laptop (192.0.2.1) and Manav's
#     (192.0.2.3); Ekta's router is 192.0.2.254 and runs the station's
#     name server there;
#   the 4G network 203.0.113.0/24: where Ira's laptop moves (203.0.113.7);
#   the press's street 198.51.100.0/24: Raghav's box (198.51.100.2);
#   c9-net joins the three (.254 on each street), like the internet, and
#     plays a website at 198.51.100.80.
# Inside the tunnel: Ira 10.9.0.1, Raghav 10.9.0.2, Manav 10.9.0.3. Each
# side reads its config file from this folder. From code/, as root:
#   sudo sh ch09-roaming/netns.sh roam [kernel|wggo]   # Ira moves to 4G mid-ping; Ira is pouch,
#                                                      #   the kernel's WireGuard or wireguard-go; Raghav is pouch
#   sudo sh ch09-roaming/netns.sh hijack [--quick-fix-roam-any]   # Manav's junk and copied letters
#   sudo sh ch09-roaming/netns.sh hijack-kernel        # the same at the kernel as Raghav
#   sudo sh ch09-roaming/netns.sh routing [quick-fix]  # Ira with two peers; Manav sends as 10.9.0.2
#   sudo sh ch09-roaming/netns.sh routing-kernel       # the kernel is Ira, from the same file
#   sudo sh ch09-roaming/netns.sh loop                 # 0.0.0.0/0 into the tunnel, nothing else
#   sudo sh ch09-roaming/netns.sh full                 # the same with FwMark and the rules, and DNS
#   sudo sh ch09-roaming/netns.sh full-wg-quick        # wg-quick and the kernel, from the same file
#   sudo sh ch09-roaming/netns.sh dns-leak             # just home, the station's name server
#   sudo sh ch09-roaming/netns.sh mtu                  # 1,500 and 1,420 bytes with "don't fragment"
#   sudo sh ch09-roaming/netns.sh config               # the kernel from wg setconf, and wg-quick up
#   sudo sh ch09-roaming/netns.sh bulk                 # 10 s of iperf3: pouch, then the kernel
#   sudo sh ch09-roaming/netns.sh down
# The private keys in the config files are TEST KEYS from the book's fixed
# seed: never use them for anything real. pouch's randomness is seeded
# and the clock it writes into letter 1 starts at a fixed time
# (POUCH_SEED, POUCH_NOW); REAL=1 uses the OS's randomness and real clock.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
POUCH=${POUCH:-$HERE/../target/release/pouch}
EX=${EX:-$HERE/../target/release/examples}
WGGO=${WGGO:-$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)/referees/wireguard-go/wireguard-go}
LOGS=${LOGS:-/tmp/pouch-ch09}
# Names nobody else picks (chapter 7's shared-VM lesson): namespaces c9-*,
# bridges br9s, br9g, br9h, cables v9-*, the wireguard-go card wg9go.
P=c9-
NS="net ira manav raghav"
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
  for c in s-net g-net h-net s-ira g-ira s-manav h-raghav; do ip link del "v9-$c" 2>/dev/null || true; done
  for n in $NS; do ip netns del "$P$n" 2>/dev/null || true; rm -rf "/etc/netns/$P$n"; done
  rm -f /etc/wireguard/c9-*.conf /etc/wireguard/c9ira.conf
  for b in br9s br9g br9h; do ip link del "$b" 2>/dev/null || true; done
  for _ in $(seq 1 20); do
    ip link show br9s >/dev/null 2>&1 || ip link show v9-s-ira >/dev/null 2>&1 || break
    sleep 0.1
  done
}
# cable NS BRIDGE CARD ADDRESS: a cable from machine NS to a street
cable() {
  ip link add "v9-$3" type veth peer name "$3" netns "$P$1"
  ip link set "v9-$3" master "$2" up
  ip -n "$P$1" addr add "$4" dev "$3"
  ip -n "$P$1" link set "$3" up
}
machines() {
  [ -x "$POUCH" ] || { echo "netns.sh: build pouch first: cd code && cargo build --release --bins --examples" >&2; exit 1; }
  down
  mkdir -p "$LOGS/bin"
  if [ "$POUCH" != "$LOGS/bin/pouch" ]; then cp "$POUCH" "$LOGS/bin/pouch"; POUCH=$LOGS/bin/pouch; fi
  cp "$EX/ch09_hijack" "$LOGS/bin/"
  for b in br9s br9g br9h; do ip link add "$b" type bridge; ip link set "$b" up; done
  for n in $NS; do
    ip netns add "$P$n"
    ip -n "$P$n" link set lo up
    ip netns exec "$P$n" sysctl -q -w net.ipv6.conf.all.disable_ipv6=1
  done
  cable net br9s s-net 192.0.2.254/24
  cable net br9g g-net 203.0.113.254/24
  cable net br9h h-net 198.51.100.254/24
  ip -n ${P}net addr add 198.51.100.80/32 dev lo
  ip netns exec ${P}net sysctl -q -w net.ipv4.ip_forward=1
  # in the lab, the router knows the way back to the tunnel's addresses
  ip -n ${P}net route add 10.9.0.0/24 via 198.51.100.2
  cable ira br9s s-ira 192.0.2.1/24
  ip -n ${P}ira route add default via 192.0.2.254
  cable manav br9s s-manav 192.0.2.3/24
  ip -n ${P}manav route add default via 192.0.2.254
  cable raghav br9h h-raghav 198.51.100.2/24
  ip -n ${P}raghav route add default via 198.51.100.254
  ip netns exec ${P}raghav sysctl -q -w net.ipv4.ip_forward=1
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
  ip -n "$P$1" addr add "$3" dev "$2"
  ip -n "$P$1" link set "$2" mtu "$4" up
}
# pouch_up NS LOG CONF [FLAGS]: pouch from a config file, and the card as
# the file's Address and MTU say
pouch_up() {
  _n=$1 _log=$2 _conf=$3; shift 3
  echo "$_n# pouch up --config ch09-roaming/$_conf --name pouch0${*:+ $*}"
  ip netns exec "$P$_n" "$POUCH" up --config "$HERE/$_conf" --name pouch0 --for "$FOR" "$@" \
    >"$LOGS/$_log" 2>&1 &
  LAST_PID=$!
  card "$_n" pouch0 "$(addr_of "$_conf")" 1420
}
addr_of() { awk -F' *= *' '/^Address/ { print $2 }' "$HERE/$1"; }
# kernel_wg NS CONF [CARD]: the kernel's WireGuard (or wireguard-go, with
# CARD=wg9go), configured from the same file through wg-quick strip
# (wg-quick reads its files under /etc/wireguard: AppArmor lets it read
# nothing in a home folder. So the file is copied there first, as c9-*.)
kernel_wg() {
  _n=$1 _conf=$2 _dev=${3:-wg0}
  etc_conf "$_conf"
  if [ "$_dev" = wg9go ]; then
    echo "$_n# wireguard-go wg9go"
    ip netns exec "$P$_n" "$WGGO" wg9go >/dev/null 2>&1
  else
    echo "$_n# ip link add wg0 type wireguard"
    ip -n "$P$_n" link add wg0 type wireguard
  fi
  echo "$_n# wg-quick strip /etc/wireguard/c9-$_conf | wg setconf $_dev /dev/stdin"
  wg-quick strip "/etc/wireguard/c9-$_conf" | ip netns exec "$P$_n" wg setconf "$_dev" /dev/stdin
  card "$_n" "$_dev" "$(addr_of "$_conf")" 1420
}
etc_conf() { # etc_conf FILE [NAME]: a copy in /etc/wireguard, only root may read it
  install -m 600 "$HERE/$1" "/etc/wireguard/${2:-c9-$1}"
}
ekta_capture() { # ekta_capture FILE [FILTER]: tcpdump on the station side of Ekta's router
  ip netns exec ${P}net tcpdump -i s-net -n -tt -U -w "$LOGS/$1" ${2:-ip} 2>/dev/null &
  EKTA=$!
  sleep 0.5
}
ekta_read() { # ekta_read FILE: her log, read back
  kill "$EKTA" 2>/dev/null || true
  wait "$EKTA" 2>/dev/null || true
  tcpdump -n -tt -r "$LOGS/$1" 2>/dev/null
}
pings() { # pings NS COUNT INTERVAL TO [ping flags]: in the background
  n=$1 c=$2 i=$3 to=$4; shift 4
  echo "$n# ping -D -O -i $i -c $c${*:+ $*} $to"
  ip netns exec "$P$n" ping -D -O -i "$i" -c "$c" "$@" "$to" >"$LOGS/ping-$n.txt" 2>&1 &
  PINGS=$!
}
gaps() { # what the pings saw: the first silence and the end of it
  awk -F'[][]' '/^\[/ { if (!t0) t0 = $2; t = $2 - t0
      if (/bytes from/) { ok++; if (gap) { printf "answers again at %.1f s\n", t; gap = 0 } }
      else if (/no answer/) { no++; if (!gap) { printf "no answer from %.1f s:%s\n", t, $3; gap = 1 } } }
    END { printf "answers: %d, unanswered: %d\n", ok, no }' "$1"
  tail -n 2 "$1" | head -1
}
endpoints() { # what pouch's log says about endpoints
  grep -E "endpoint moves|endpoint [0-9]|: tally|AllowedIPs|inside source|no peer" "$1" || true
}

case ${1:-} in
  roam)
    who=${2:-pouch}
    FOR=40
    machines
    pouch_up raghav raghav.txt raghav.conf
    sleep 0.3
    case $who in
      pouch) pouch_up ira ira.txt ira.conf ;;
      kernel) kernel_wg ira ira.conf wg0 ;;
      wggo) kernel_wg ira ira.conf wg9go ;;
    esac
    ekta_capture roam-ekta.pcap "udp port 51820"
    sleep 1
    pings ira 60 0.5 10.9.0.2
    sleep 10
    echo "ira# ip addr add 203.0.113.7/24 dev g-ira; ip link del s-ira; ip route replace default via 203.0.113.254   (at 10 s: a new 4G cable g-ira, the station cable s-ira gone)"
    ip link add v9-g-ira type veth peer name g-ira netns ${P}ira
    ip link set v9-g-ira master br9g up
    ip -n ${P}ira addr add 203.0.113.7/24 dev g-ira
    ip -n ${P}ira link set g-ira up
    ip -n ${P}ira link del s-ira
    ip -n ${P}ira route replace default via 203.0.113.254
    wait "$PINGS" || true
    gaps "$LOGS/ping-ira.txt"
    if [ "$who" != pouch ]; then
      d=wg0; [ "$who" = wggo ] && d=wg9go
      echo "ira# wg show $d endpoints"
      ip netns exec ${P}ira wg show $d endpoints
    fi
    echo "--- Ekta's log (the station side), letters to and from 51820: $(ekta_read roam-ekta.pcap | wc -l) lines"
    echo "--- Raghav's pouch"
    wait "$LAST_PID" 2>/dev/null || true
    sleep 0.5
    endpoints "$LOGS/raghav.txt"
    ;;
  hijack | hijack-kernel)
    FOR=24
    machines
    if [ "$1" = hijack ]; then pouch_up raghav raghav.txt raghav.conf ${2:-}; RPID=$LAST_PID
    else kernel_wg raghav raghav.conf wg0; fi
    ekta_capture hijack-ekta.pcap "udp port 51820"
    pouch_up ira ira.txt ira.conf
    sleep 1
    ip netns exec ${P}ira ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1 || true
    pings raghav 50 0.2 10.9.0.1
    sleep 2
    if [ "$1" = hijack-kernel ]; then
      echo "raghav# wg show wg0 endpoints"; ip netns exec ${P}raghav wg show wg0 endpoints
    fi
    cp "$LOGS/hijack-ekta.pcap" "$LOGS/ekta-so-far.pcap"
    echo "manav# ch09_hijack ekta-so-far.pcap --to 198.51.100.2:51820 --send-from 192.0.2.3:40000 --junk --times 20"
    ip netns exec ${P}manav "$LOGS/bin/ch09_hijack" "$LOGS/ekta-so-far.pcap" --to 198.51.100.2:51820 \
      --send-from 192.0.2.3:40000 --junk --times 20
    if [ "$1" = hijack-kernel ]; then
      echo "raghav# wg show wg0 endpoints"; ip netns exec ${P}raghav wg show wg0 endpoints
    fi
    echo "manav# ch09_hijack ekta-so-far.pcap --to 198.51.100.2:51820 --send-from 192.0.2.3:40001 --replay --times 20"
    ip netns exec ${P}manav "$LOGS/bin/ch09_hijack" "$LOGS/ekta-so-far.pcap" --to 198.51.100.2:51820 \
      --send-from 192.0.2.3:40001 --replay --times 20
    wait "$PINGS" || true
    gaps "$LOGS/ping-raghav.txt"
    if [ "$1" = hijack-kernel ]; then
      echo "raghav# wg show wg0 endpoints"; ip netns exec ${P}raghav wg show wg0 endpoints
      echo "raghav# wg show wg0 transfer"; ip netns exec ${P}raghav wg show wg0 transfer
    else
      echo "--- Raghav's pouch"
      wait "$RPID" 2>/dev/null || true
      grep -E "quick fix|endpoint moves|refused|Copy|tally|endpoint [0-9]" "$LOGS/raghav.txt" >"$LOGS/raghav-short.txt" || true
      head -n 8 "$LOGS/raghav-short.txt"
      echo "..."
      tail -n 4 "$LOGS/raghav-short.txt"
      echo "lines 'no seal fits': $(grep -c 'no seal fits' "$LOGS/raghav.txt" || true); lines 'Copy, refused': $(grep -c 'Copy, refused' "$LOGS/raghav.txt" || true); endpoint moves: $(grep -c 'endpoint moves from' "$LOGS/raghav.txt" || true)"
    fi
    ekta_read hijack-ekta.pcap >/dev/null
    ;;
  routing | routing-kernel)
    FOR=20
    conf=ira-two.conf
    [ "${2:-}" = quick-fix ] && conf=ira-quick-fix.conf
    MARK=$(dmesg | tail -n 1 | sed -n 's/^\[ *\([0-9.]*\)\].*/\1/p')   # a time, not a line count: the log is a ring
    machines
    pouch_up raghav raghav.txt raghav.conf
    if [ "$1" = routing ]; then pouch_up ira ira.txt "$conf"; IPID=$LAST_PID
    else kernel_wg ira "$conf" wg0; fi
    pouch_up manav manav.txt manav.conf --who Manav
    sleep 1
    echo "ira# ping -c 3 10.9.0.2; ping -c 3 10.9.0.3"
    ip netns exec ${P}ira ping -c 3 -i 0.3 -W 1 10.9.0.2 | grep -E 'bytes from|transmitted' || true
    ip netns exec ${P}ira ping -c 3 -i 0.3 -W 1 10.9.0.3 | grep -E 'bytes from|transmitted' || true
    echo "manav# ip addr add 10.9.0.2/32 dev pouch0; ping -c 5 -I 10.9.0.2 10.9.0.1   (Manav writes Raghav's address as the sender)"
    ip -n ${P}manav addr add 10.9.0.2/32 dev pouch0
    ip netns exec ${P}manav ping -c 5 -i 0.3 -W 1 -I 10.9.0.2 10.9.0.1 | grep -E 'bytes from|transmitted' || true
    echo "manav# ping -c 5 10.9.0.1   (from his own 10.9.0.3)"
    ip netns exec ${P}manav ping -c 5 -i 0.3 -W 1 -I 10.9.0.3 10.9.0.1 | grep -E 'bytes from|transmitted' || true
    if [ "$1" = routing-kernel ]; then
      echo "ira# wg show wg0 allowed-ips"; ip netns exec ${P}ira wg show wg0 allowed-ips
      echo "ira# dmesg | grep 'unallowed src'"
      sleep 1
      # only this run's lines: the kernel's log keeps earlier runs too
      dmesg | awk -v m="${MARK:-0}" '{ t = $0; sub(/^\[ */, "", t); sub(/\].*/, "", t); if (t + 0 > m + 0) print }' | grep 'unallowed src' | grep '10\.9\.0\.2' | sed 's/^\[ *[0-9.]*\] //' || true
    else
      wait "$IPID" 2>/dev/null || true
      echo "--- Ira's pouch"
      grep "TUN gave" "$LOGS/ira.txt" | sed 's/: IPv4 .* ICMP/: ICMP/' || true
      endpoints "$LOGS/ira.txt"
    fi
    ;;
  loop | full)
    FOR=16
    machines
    pouch_up raghav raghav.txt raghav.conf
    ip netns exec ${P}raghav python3 "$HERE/dns.py" 10.9.0.2 Raghav 14 >"$LOGS/dns-raghav.txt" 2>&1 &
    ekta_capture full-ekta.pcap
    [ "$1" = loop ] && FOR=5
    pouch_up ira ira.txt ira-full.conf
    if [ "$1" = loop ]; then
      echo "ira# ip route replace default dev pouch0   (AllowedIPs 0.0.0.0/0, and nothing else)"
      ip -n ${P}ira route replace default dev pouch0
    else
      echo "ira# ip rule add not fwmark 51820 table 51820"
      echo "ira# ip route add default dev pouch0 table 51820"
      echo "ira# ip rule add table main suppress_prefixlength 0"
      ip -n ${P}ira rule add not fwmark 51820 table 51820
      ip -n ${P}ira route add default dev pouch0 table 51820
      ip -n ${P}ira rule add table main suppress_prefixlength 0
      mkdir -p /etc/netns/${P}ira
      echo "nameserver 10.9.0.2" >/etc/netns/${P}ira/resolv.conf
      echo "ira# echo nameserver 10.9.0.2 > resolv.conf   (the file's DNS line)"
      echo "ira# ip rule"; ip -n ${P}ira rule
    fi
    sleep 1
    echo "ira# ping -c 3 10.9.0.2; ping -c 3 198.51.100.80"
    ip netns exec ${P}ira ping -c 3 -i 0.3 -W 1 10.9.0.2 | grep -E 'bytes from|transmitted' || true
    ip netns exec ${P}ira ping -c 3 -i 0.3 -W 1 198.51.100.80 | grep -E 'bytes from|transmitted' || true
    if [ "$1" = full ]; then
      echo "ira# dig +short +tries=1 +timeout=2 proofs.press.example"
      ip netns exec ${P}ira dig +short +tries=1 +timeout=2 proofs.press.example || true
    fi
    sleep 0.5
    echo "--- Ekta's log (the station side): $(ekta_read full-ekta.pcap >"$LOGS/full-ekta.txt"; wc -l <"$LOGS/full-ekta.txt") lines"
    head -n 4 "$LOGS/full-ekta.txt"
    echo "letters to 198.51.100.2.51820: $(grep -c '> 198.51.100.2.51820' "$LOGS/full-ekta.txt" || true); lines naming 198.51.100.80: $(grep -c '198.51.100.80' "$LOGS/full-ekta.txt" || true); lines on port 53: $(grep -c '\.53[: ]' "$LOGS/full-ekta.txt" || true)"
    echo "--- Ira's pouch"
    [ "$1" = loop ] && { wait "$LAST_PID" 2>/dev/null || true; }
    grep -E "mark|TUN gave|letter 1 \(|letter 2|tally|could not" "$LOGS/ira.txt" | head -n 12 || true
    echo "lines 'the TUN gave ... UDP ... to 198.51.100.2': $(grep -c 'TUN gave.*198.51.100.2' "$LOGS/ira.txt" || true)"
    echo "--- Raghav's name server"
    cat "$LOGS/dns-raghav.txt"
    ;;
  full-wg-quick)
    FOR=12
    machines
    pouch_up raghav raghav.txt raghav.conf
    # wg-quick's interface name is the file's name; DNS needs resolvconf
    # outside the lab's machines, so this copy leaves the DNS line out
    grep -v '^DNS' "$HERE/ira-full.conf" >"$LOGS/ira-full-nodns.conf"
    install -m 600 "$LOGS/ira-full-nodns.conf" /etc/wireguard/c9ira.conf
    echo "ira# wg-quick up c9ira   (/etc/wireguard/c9ira.conf: ira-full.conf without its DNS line)"
    ip netns exec ${P}ira wg-quick up c9ira 2>&1 | sed 's/^/  /'
    echo "ira# ip rule"; ip -n ${P}ira rule
    echo "ira# ip route show table 51820"; ip -n ${P}ira route show table 51820
    echo "ira# ping -c 3 198.51.100.80"
    ip netns exec ${P}ira ping -c 3 -i 0.3 -W 1 198.51.100.80 | grep -E 'bytes from|transmitted' || true
    ip netns exec ${P}ira wg-quick down c9ira >/dev/null 2>&1 || true
    ;;
  dns-leak)
    FOR=10
    machines
    pouch_up raghav raghav.txt raghav.conf
    ip netns exec ${P}net python3 "$HERE/dns.py" 192.0.2.254 Ekta 8 >"$LOGS/dns-ekta.txt" 2>&1 &
    ekta_capture dns-ekta.pcap
    pouch_up ira ira.txt ira.conf
    mkdir -p /etc/netns/${P}ira
    echo "nameserver 192.0.2.254" >/etc/netns/${P}ira/resolv.conf
    echo "ira# cat /etc/resolv.conf   (the station Wi-Fi's own name server)"
    ip netns exec ${P}ira cat /etc/resolv.conf
    sleep 1
    echo "ira# ping -c 2 10.9.0.2"
    ip netns exec ${P}ira ping -c 2 -i 0.3 -W 1 10.9.0.2 | grep -E 'transmitted' || true
    echo "ira# dig +short +tries=1 +timeout=2 proofs.press.example"
    ip netns exec ${P}ira dig +short +tries=1 +timeout=2 proofs.press.example || true
    sleep 0.5
    echo "--- Ekta's log (the station side)"
    ekta_read dns-ekta.pcap | grep -v 'ARP' || true
    sleep 6
    echo "--- Ekta's name server"
    cat "$LOGS/dns-ekta.txt"
    ;;
  mtu)
    FOR=10
    machines
    pouch_up raghav raghav.txt raghav.conf
    ekta_capture mtu-ekta.pcap "udp port 51820"
    pouch_up ira ira.txt ira.conf
    sleep 1
    ip netns exec ${P}ira ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1 || true
    echo "ira# ip link show pouch0 | grep -o 'mtu [0-9]*'"
    ip -n ${P}ira link show pouch0 | grep -o 'mtu [0-9]*'
    echo "ira# ping -c 1 -M do -s 1472 10.9.0.2   (1,472 + 8 + 20 = 1,500 bytes, don't fragment)"
    ip netns exec ${P}ira ping -c 1 -W 1 -M do -s 1472 10.9.0.2 2>&1 | grep -v -E '^PING|^---|^$|^rtt' || true
    echo "ira# ping -c 1 -M do -s 1392 10.9.0.2   (1,392 + 8 + 20 = 1,420 bytes)"
    ip netns exec ${P}ira ping -c 1 -W 1 -M do -s 1392 10.9.0.2 2>&1 | grep -E 'error|transmitted|bytes from' || true
    sleep 0.5
    echo "--- Ekta's log (the station side), the biggest letters"
    ekta_read mtu-ekta.pcap | grep -E 'length 14[0-9][0-9]' || true
    ;;
  config)
    FOR=10
    machines
    kernel_wg raghav raghav.conf wg0
    pouch_up ira ira.txt ira.conf
    sleep 1
    echo "ira# ping -c 3 10.9.0.2   (pouch, from ira.conf, to the kernel, from raghav.conf)"
    ip netns exec ${P}ira ping -c 3 -i 0.3 -W 1 10.9.0.2 | grep -E 'transmitted' || true
    echo "raghav# wg show wg0"
    ip netns exec ${P}raghav wg show wg0 | grep -E 'peer|endpoint|allowed|handshake|transfer' || true
    wait "$LAST_PID" 2>/dev/null || true
    down
    machines
    FOR=10
    pouch_up raghav raghav.txt raghav.conf
    etc_conf ira.conf c9ira.conf
    echo "ira# wg-quick up c9ira   (/etc/wireguard/c9ira.conf: the same file as ira.conf)"
    ip netns exec ${P}ira wg-quick up c9ira 2>&1 | sed 's/^/  /'
    echo "ira# ping -c 3 10.9.0.2"
    ip netns exec ${P}ira ping -c 3 -i 0.3 -W 1 10.9.0.2 | grep -E 'transmitted' || true
    echo "ira# wg show c9ira latest-handshakes"
    ip netns exec ${P}ira wg show c9ira latest-handshakes | sed 's/\t[0-9]*$/\t(a time)/'
    ip netns exec ${P}ira wg-quick down c9ira >/dev/null 2>&1 || true
    ;;
  bulk)
    FOR=30
    machines
    pouch_up raghav raghav.txt raghav.conf
    pouch_up ira ira.txt ira.conf
    sleep 1
    ip netns exec ${P}ira ping -c 1 -W 2 10.9.0.2 >/dev/null 2>&1 || true
    ip netns exec ${P}raghav iperf3 -s -1 -B 10.9.0.2 >/dev/null 2>&1 &
    sleep 0.5
    echo "ira# iperf3 -c 10.9.0.2 -t 10   (pouch on both sides)"
    ip netns exec ${P}ira iperf3 -c 10.9.0.2 -t 10 -f m | grep -E 'sender|receiver'
    down
    machines
    kernel_wg raghav raghav.conf wg0
    kernel_wg ira ira.conf wg0
    sleep 0.5
    ip netns exec ${P}ira ping -c 1 -W 2 10.9.0.2 >/dev/null 2>&1 || true
    ip netns exec ${P}raghav iperf3 -s -1 -B 10.9.0.2 >/dev/null 2>&1 &
    sleep 0.5
    echo "ira# iperf3 -c 10.9.0.2 -t 10   (the kernel's WireGuard on both sides)"
    ip netns exec ${P}ira iperf3 -c 10.9.0.2 -t 10 -f m | grep -E 'sender|receiver'
    ;;
  down) down ;;
  *) echo "usage: sudo sh ch09-roaming/netns.sh roam [kernel|wggo]|hijack [--quick-fix-roam-any]|hijack-kernel|routing [quick-fix]|routing-kernel|loop|full|full-wg-quick|dns-leak|mtu|config|bulk|down" >&2; exit 1 ;;
esac
down
