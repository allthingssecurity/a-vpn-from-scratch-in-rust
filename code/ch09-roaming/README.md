# Chapter 9: Ira on the move (roaming and routing)

What is here:

- `byhand.py`: every number the chapter works by hand (prefixes in binary, the table lookups, the two /1 halves,
  1,420 = 1,500 − 40 − 8 − 32). `python3 byhand.py --answers` adds the "Your turn" answers.
- The config files, in the official tools' INI format, with the book's TEST KEYS (never for anything real):
  `ira.conf` (just home), `ira-full.conf` (all traffic, FwMark, DNS), `ira-two.conf` (two peers),
  `ira-quick-fix.conf` (Raghav's quick fix), `raghav.conf`, `manav.conf`, and `phone.conf` (LAB DEMO KEY: DO NOT USE).
- `netns.sh`: the lab VM's runs, five machines in network namespaces (`c9-*`). `dns.py`: the lab's tiny name server.
- `vm.sh` and `run.sh`: rerun everything the chapter quotes into `results/raw/ch09-*.txt` (`sh code/ch09-roaming/run.sh`
  on the Mac; no `sudo` on the Mac).
- `mac-sudo.sh`: the two Mac steps that need the administrator (`full`: all traffic on macOS with the two /1 routes
  and an endpoint route; `phone`: pouch waits on this Mac's Wi-Fi for the official app). Run them yourself, from
  `code`: `sudo sh ch09-roaming/mac-sudo.sh full` and `sudo sh ch09-roaming/mac-sudo.sh phone`.

Every lab step runs inside the lab VM, in `vpn-book/code` after `git checkout ch09` and
`cargo build --release --bins --examples` (enter the VM with `limactl shell pouch-lab`). wireguard-go must be built
once: `sh code/lab/setup.sh wggo`, on the Mac, from the `vpn-book` folder.

```
# Step 1 (9.2): Ira moves from the station Wi-Fi to 4G mid-ping; pouch on both sides
sudo sh ch09-roaming/netns.sh roam
# Step 2 (9.2): the same with the kernel's WireGuard, then wireguard-go, as Ira
sudo sh ch09-roaming/netns.sh roam kernel
sudo sh ch09-roaming/netns.sh roam wggo
# Step 3 (9.3): Manav's junk letters and copies, against pouch and against the kernel
sudo sh ch09-roaming/netns.sh hijack
sudo sh ch09-roaming/netns.sh hijack-kernel
# Step 4 (9.4): what pouch reads in a config file, on the Mac or in the VM
./target/release/pouch conf ch09-roaming/ira-two.conf
# Step 5 (9.5): Ira with two peers; Manav sends with Raghav's address inside (pouch, then the kernel)
sudo sh ch09-roaming/netns.sh routing
sudo sh ch09-roaming/netns.sh routing-kernel
sudo dmesg | grep 'unallowed src'
# Step 6 (9.6): all traffic: the loop, then FwMark and the rules, then wg-quick doing the same
sudo sh ch09-roaming/netns.sh loop
sudo sh ch09-roaming/netns.sh full
sudo sh ch09-roaming/netns.sh full-wg-quick
# Step 7 (9.7): the DNS leak with just home and the station's name server
sudo sh ch09-roaming/netns.sh dns-leak
# Step 8 (9.8): 1,500 and 1,420 bytes with "don't fragment"
sudo sh ch09-roaming/netns.sh mtu
# Step 9 (9.9): the same files read by wg setconf and wg-quick; the phone's QR code
sudo sh ch09-roaming/netns.sh config
sudo apt install qrencode
qrencode -t ASCII -m 2 < ch09-roaming/phone.conf
qrencode -t SVG -o phone-qr.svg < ch09-roaming/phone.conf
# Step 10 (9.10): Raghav's quick fixes
sudo sh ch09-roaming/netns.sh hijack --quick-fix-roam-any
sudo sh ch09-roaming/netns.sh routing quick-fix
# Step 11 (9.11): 10 s of iperf3 through pouch, then through the kernel (heavy: nothing else at the same time)
sudo sh ch09-roaming/netns.sh bulk
```

The kernel writes at most ten debug lines in five seconds: leave a few seconds between steps before reading `dmesg`.
`sudo sh ch09-roaming/netns.sh down` removes every `c9-*` machine.
