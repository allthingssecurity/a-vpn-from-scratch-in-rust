# War stories, chapter 1

## 1. Lima forwarded the VM's UDP port to the Mac, despite the "udp ignore" rule

**What happened.** `sh code/lab/setup.sh vm` made `pouch-lab` with the scaffold's two rules (from the lab probe):
`{"guestPortRange": [1, 65535], "ignore": true}` and `{"guestPortRange": [1, 65535], "proto": "udp", "ignore": true}`.
A listener on the VM's `0.0.0.0:7701` (UDP) then appeared on the Mac. Lima's log (`~/.lima/pouch-lab/ha.stderr.log`):

```
"msg":"Forwarding UDP from 0.0.0.0:7701 to 127.0.0.1:7701"
...
"msg":"Port forwarding closed proto:udp host:127.0.0.1:7701 guest:0.0.0.0:7701"
```

It had also tried mDNS at boot (`Forwarding UDP from 0.0.0.0:5353 to 127.0.0.1:5353`, refused because the Mac's own
mDNS holds the port). On the Mac, 7701 is Raghav's port in every later chapter: a VM-side listener would have
silently sat on it.

**The cause, as far as tested.** With Lima 2.2.0 the rules without a `guestIP` did not stop UDP. Lima's own template
documents the ignore-everything rule as `guestIP: 0.0.0.0, proto: any, ignore: true`. That alone stopped
`0.0.0.0` listeners but Lima still forwarded `127.0.0.1:323` (chrony) through its built-in fallback rule for
`127.0.0.1`.

**The fix.** Two rules, both `proto: any`: one for `guestIP: 0.0.0.0`, one for `guestIP: 127.0.0.1`. With them
Lima's log says `TCP (except for SSH) and UDP port forwarding is disabled`, and listeners on 0.0.0.0 and 127.0.0.1
(UDP and TCP, and UDP on `::`) produced no forwarding line and nothing on the Mac's ports 7701-7705 (`lsof`).
`code/lab/linux-box.sh` (FORWARDS) now writes these two rules. The existing VM was changed with
`limactl edit pouch-lab --set '.portForwards = [...]'` (stopped, edited, started). A fresh `create` with the new
rules was not repeated.

**What still works.** Mac to VM over vzNAT is not port forwarding: `192.168.64.1` (the Mac's `bridge100`) to
`192.168.64.2:7701` (the VM's `lima0`) carried every card before and after the change.

## 2. `linux-box.sh run .` spilled the checkout into ~/work

`linux-box.sh run DIR CMD` names the copy `$(basename "$DIR")`. With `DIR=.` that is `.`, so it ran
`rm -rf ~/work/.` and copied the book straight into `~/work/`, and `cd ~/work/vpn-book-ch01` then failed
(`sh: 1: cd: can't cd to .../work/vpn-book-ch01/code`). Fixed: `DIR=$(cd "$DIR" && pwd)` before `basename`.

## 3. Loopback was slower than the VM, once

In two full runs of `run.sh`, the first of three round-trip runs on 127.0.0.1 had a median of 155 and 146 µs; the
runs after it 63 to 67 µs. The VM's runs: 83, 82, 47 and 94, 84, 49 µs (the chapter quotes the second `run.sh`). A card to a whole second machine came back faster than a card to the same machine, in some
runs. The numbers are dominated by how quickly each process is woken up, not by distance; the chapter says so.
