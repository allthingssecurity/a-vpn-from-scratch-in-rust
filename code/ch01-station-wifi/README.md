# Chapter 1: What the station Wi-Fi sees

pouch at tag `ch01` (version 0.1.0) can send a plain UDP card, listen for cards,
carry a hand-built inner card (20 bytes of IPv4 header, 8 of UDP header, then the
text) inside a UDP card, and time round trips. Nothing is hidden or sealed.

- `byhand.py`: every number the chapter works by hand, in its order
  (from `code/`, `python3 ch01-station-wifi/byhand.py --answers` adds the Your turn answers).
- `run.sh`: reruns every output the chapter quotes into `results/raw/ch01-*.txt`
  (the Mac and the lab VM `pouch-lab`; no sudo on the Mac). The chapter does not
  ask you to run it.

The commands, from `code/` (on the Mac) or from `vpn-book/code` inside the lab VM
(`limactl shell pouch-lab`). Use your VM's address from "Before you start" in
place of 192.168.64.2.

```
cargo run -q --release -- listen --on 127.0.0.1:7701                 # Mac, terminal 1
cargo run -q --release -- send --to 127.0.0.1:7701 "Is Revati's proof ready?"
cargo run -q --release -- listen --on 0.0.0.0:7701                   # in the VM
sudo tcpdump -n -X -i lima0 udp port 7701                             # in the VM, Ekta's view
cargo run -q --release -- carry --to 192.168.64.2:7701 send revati-v3.pdf
cargo run -q --release -- carry --to 192.168.64.2:7701 --from-port 7702 print 500 of revati-v3
cargo run -q --release -- listen --on 127.0.0.1:7701 --answer --quiet  # Mac, terminal 1
cargo run -q --release -- roundtrip --to 127.0.0.1:7701 --count 200
cargo run -q --release -- listen --on 0.0.0.0:7701 --answer --quiet  # in the VM
cargo run -q --release -- roundtrip --to 192.168.64.2:7701 --count 200
sudo tcpdump -n -i eth0 -c 1 udp port 53     # in the VM; then, in a second VM terminal:
getent ahostsv4 www.example.com
```

`sudo` appears only inside the VM, for tcpdump: watching a connection's traffic
needs root there.
