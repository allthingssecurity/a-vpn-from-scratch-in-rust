# Chapter 4: A fingerprint machine (BLAKE2s, and HMAC over it)

pouch at tag `ch04` (version 0.4.0) has BLAKE2s and its keyed mode
(`pouch/src/blake2s.rs`, RFC 7693), HMAC over BLAKE2s (`pouch/src/hmac.rs`,
RFC 2104) and the protocol's key stretcher Kdf1, Kdf2 and Kdf3
(`pouch/src/kdf.rs`, HKDF over HMAC-BLAKE2s), all from scratch. They are checked
against RFC 7693's Appendix B (round by round) and Appendix E self-test, six
keyed answers from the BLAKE2 designers' reference file, and the three KDF cases
in wireguard-go's `device/kdf_test.go` at commit `b3bc704`
(`pouch/tests/rfc7693.rs`, `pouch/tests/kdf.rs`). `pouch tunnel` now also takes
one typed secret, `--secret HEX --side ira|raghav`: each start draws a 16-byte
salt from `/dev/urandom`, sends it in front of every card, and
`Kdf2(salt, secret)` gives the keys (the first seals Ira's cards, the second
Raghav's). Chapter 3's `--seal-key` and `--open-key` still work.

- `byhand.py`: every number the chapter works by hand, in its order, with
  Python's own `hashlib.blake2s` and `hmac` as an independent check
  (`--answers` adds the Your turn answers). Python 3.9 or newer.
- `netns.sh`: inside the lab VM, as root, from `code/`: chapter 2's three
  machines, and the tunnel with one typed secret. Its secret is a TEST SECRET
  made from the book's fixed seed.
- `vm.sh`: every VM run the chapter quotes (chapter 3's restart, two restarts
  with salts, Manav's changed salt, the 1,432-byte limit); `run.sh` calls it.
- `run.sh`: reruns every output into `results/raw/ch04-*.txt` (the Mac as an
  ordinary user, and the lab VM, including wireguard-go's own `TestKDF` there).
  No sudo on the Mac. The salts come from the OS's randomness, so the VM's
  bytes differ on every run; the checks look at sizes, verdicts and that two
  starts' salts differ.

On the Mac, from `code` (no sudo):

```
cargo test -q -p pouch --test rfc7693 --test kdf        # the referees
cargo run -q --release --example ch04_fingerprint       # every print in the chapter
cargo run -q --release --example ch04_speed             # MB/s, HMACs and Kdf2s a second
```

In the lab VM, from `vpn-book/code` (after `git checkout ch04` and
`cargo build --release`, as yourself). `netns.sh up` always stops every pouch
and removes the machines first, so running it again is a clean restart. Start
`tcpdump` (Ekta's view, in a second VM shell) after `up`, never before: `up`
removes the cable it listens on. The steps are numbered; the chapter names them.

```
# Step 1 (the opening's wall): chapter 3's tunnel, started twice.
sudo sh ch03-seal/netns.sh up
sudo ip netns exec ira tcpdump -n -X -c 1 -i eth0 udp port 7701   # second shell
sudo ip netns exec ira ping -c 1 10.9.0.2
sudo sh ch03-seal/netns.sh up            # again: then the same tcpdump and ping

# Step 2 (4.7): wireguard-go's own KDF test. Once, on the Mac, from the
# vpn-book folder: sh code/lab/setup.sh wggo (builds wireguard-go in the VM).
(cd ~/referees/wireguard-go && go test -run TestKDF -v ./device/)

# Step 3 (4.10): one secret, a new salt at each start.
sudo sh ch04-fingerprint/netns.sh up
sudo ip netns exec ira ping -c 3 10.9.0.2
cat /tmp/pouch-ch04/ira.txt /tmp/pouch-ch04/raghav.txt     # the two logs

# Step 4 (4.10): the restart, twice: up, then Ekta's capture, then one ping.
sudo sh ch04-fingerprint/netns.sh up
sudo ip netns exec ira tcpdump -n -X -c 1 -i eth0 udp port 7701   # second shell
sudo ip netns exec ira ping -c 1 10.9.0.2

# Step 5 (4.10): Manav sets the salt's first byte to 0x00, in this order: up,
# his relay (it keeps running), then the ping from the other shell.
sudo env IRA_PEER=192.0.2.3:7702 sh ch04-fingerprint/netns.sh up
sudo ip netns exec manav ./target/release/pouch tamper --on 192.0.2.3:7702 --to 192.0.2.2:7701 --set 0=00
sudo ip netns exec ira ping -c 2 10.9.0.2                          # second shell
cat /tmp/pouch-ch04/raghav.txt                                     # "the seal does not fit"

# Step 6 (4.9): the biggest packet the TUN takes, 1,432 bytes: ping's -s
# counts only its data, and adds 8 + 20 bytes of headers: 1,404 + 28 = 1,432.
sudo sh ch04-fingerprint/netns.sh up
sudo ip netns exec ira ping -c 1 -s 1404 10.9.0.2

# Step 7 (4.11): one ping, timed on both machines' TUN and cable.
sudo sh ch04-fingerprint/netns.sh up
sudo ip netns exec ira tcpdump -n -tt -i any -c 4 'icmp or udp'      # second shell
sudo ip netns exec raghav tcpdump -n -tt -i any -c 4 'icmp or udp'   # third shell
sudo ip netns exec ira ping -c 1 10.9.0.2

sudo sh ch04-fingerprint/netns.sh down
```

The salts come from `/dev/urandom`, so every byte after the 28 bytes of
headers differs on your run; the sizes, the zero counter and the verdicts do
not.
