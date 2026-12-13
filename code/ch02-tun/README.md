# Chapter 2: A network card made of software (TUN)

pouch at tag `ch02` (version 0.2.0) can open a TUN device (`/dev/net/tun` on
Linux, a utun on macOS, both needing the administrator), print the real packets
the system posts into it (`pouch tun`), carry them to a peer as UDP payloads and
write what arrives back into the system (`pouch tunnel`), and play Manav on the
path, changing one byte and redoing the sums (`pouch tamper`). Nothing is sealed.

- `byhand.py`: every number the chapter works by hand, in its order
  (from `code/`, `python3 ch02-tun/byhand.py --answers` adds the Your turn answers).
- `netns.sh`: inside the lab VM, as root, from `code/`: three separate machines
  (ira, raghav, manav) on one cable, and the tunnel between ira and raghav.
- `vm.sh`: every VM run the chapter quotes; `run.sh` calls it.
- `run.sh`: reruns every output into `results/raw/ch02-*.txt` (the Mac as an
  ordinary user, and the lab VM). It never uses sudo on the Mac; it prints the
  Mac steps that need it at the end.
- `mac-sudo.sh`: those Mac steps, scripted, for one run in your own terminal,
  from `code/`: `sudo sh ch02-tun/mac-sudo.sh`. It builds as you, opens a utun
  and pings once, starts the lab VM's end (pouch-lab) and pings through the
  tunnel three times, saves `results/raw/ch02-mac-sudo-*.txt`, then stops
  everything and removes the routes.

In the lab VM, from `vpn-book/code` (after `cargo build --release`):

```
sudo ./target/release/pouch tun --name pouch0       # terminal 1
sudo ip addr add 10.9.0.1/24 dev pouch0             # terminal 2
sudo ip link set pouch0 up
ping -c 1 10.9.0.2
sudo sh ch02-tun/netns.sh up                        # the naked tunnel
sudo ip -n ira route                                # Ira's rule book
sudo ip netns exec ira ping -c 3 10.9.0.2
sudo ip netns exec ira tcpdump -n -X -i eth0 udp port 7700   # Ekta's view
# 2.7: Ira's cards via Manav. `up` first: it stops every pouch, Manav's too.
sudo env IRA_PEER=192.0.2.3:7702 sh ch02-tun/netns.sh up
sudo ip netns exec manav ./target/release/pouch tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 --set 44=4d
sudo ip netns exec ira ping -c 2 10.9.0.2           # second terminal
# 2.8: a TUN made for you, opened without sudo, then removed
sudo ip tuntap add dev pouch1 mode tun user $USER
./target/release/pouch tun --name pouch1            # Ctrl-C to stop
sudo ip tuntap del dev pouch1 mode tun
# 2.8: Raghav's quick fix, then ping both ways
sudo env RAGHAV_FLAGS=--packet-info sh ch02-tun/netns.sh up
sudo ip netns exec ira ping -c 2 10.9.0.2
sudo ip netns exec raghav ping -c 2 10.9.0.1
cat /tmp/pouch-ch02/ira.txt /tmp/pouch-ch02/raghav.txt
# 2.9: the biggest card, with the TUN at 1500, then at the default 1472
sudo env MTU=1500 sh ch02-tun/netns.sh up
sudo ip netns exec ira ping -c 1 -s 1472 10.9.0.2
sudo sh ch02-tun/netns.sh up
sudo ip netns exec ira ping -c 1 -s 1472 10.9.0.2
# 2.10: 50 pings, 50 ms apart, plain and through the tunnel (ping prints
# an average; the chapter's medians come from each ping's own time= lines)
sudo env FLAGS=--quiet sh ch02-tun/netns.sh up
sudo ip netns exec ira ping -c 50 -i 0.05 192.0.2.2
sudo ip netns exec ira ping -c 50 -i 0.05 10.9.0.2
sudo sh ch02-tun/netns.sh down
```

On the Mac, from `code` (sudo: making a utun and giving it an address change the
whole machine). Use your VM's address in place of 192.168.64.2:

```
cargo build --release
sudo ./target/release/pouch tun                     # then, second terminal:
sudo ifconfig utunN 10.9.0.1 10.9.0.2 mtu 1472 up   # N from pouch's first line
ping -c 1 10.9.0.2
# The tunnel to the VM. In the VM first:
#   sudo ./target/release/pouch tunnel --on 192.168.64.2:7701 --peer 192.168.64.1:7700 --name pouch0
#   sudo ip addr add 10.9.0.2/24 dev pouch0 && sudo ip link set pouch0 mtu 1472 up
sudo ./target/release/pouch tunnel --peer 192.168.64.2:7701
sudo ifconfig utunN 10.9.0.1 10.9.0.2 mtu 1472 up
ping -c 3 10.9.0.2
```
