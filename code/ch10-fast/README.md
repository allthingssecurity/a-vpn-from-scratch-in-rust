# Chapter 10: Fast enough to forget it is there

What is here:

- `byhand.py`: every number the chapter works by hand (Mbit/s and MB/s, the time budget of one packet, system calls
  per letter, the replay window against a batch). `python3 byhand.py --answers` adds the "Your turn" answers.
- `ira.conf`, `raghav.conf`, `ira-manav.conf`: the two ends of the lab's tunnel, in the official tools' INI format,
  with the book's TEST KEYS (never for anything real).
- `netns.sh`: the lab VM's runs, three machines in network namespaces (`c10-*`) on one cable.
- `vm.sh` and `run.sh`: rerun everything the chapter quotes into `results/raw/ch10-*.txt` (`sh code/ch10-fast/run.sh`
  on the Mac; no `sudo` on the Mac; about 25 minutes, most of it iperf3 in the VM).

The speed example runs anywhere, as an ordinary user, from `code`:

```
# Step 1 (10.4): seal and open in one process, chapter 9's way and chapter 10's, then several threads
cargo run --release --example ch10_speed
```

Every other step runs inside the lab VM, in `vpn-book/code` (enter the VM with `limactl shell pouch-lab`).
wireguard-go must be built once: `sh code/lab/setup.sh wggo`, on the Mac, from the `vpn-book` folder. iperf3 came with
the lab VM (`sh code/lab/setup.sh vm` installs it); `perf` is Ubuntu's `linux-tools` package for the running kernel.
Chapter 9's pouch is the "before" of every comparison, so build it once and keep a copy:

```
# Step 2 (10.1): chapter 9's pouch, kept as /tmp/pouch-0.9, then this chapter's
git checkout ch09 && cargo build --release --bins && cp target/release/pouch /tmp/pouch-0.9
git checkout ch10 && cargo build --release --bins --examples
# Step 3 (10.3): perf, if it is not there yet
sudo apt install linux-tools-$(uname -r)
# Step 4 (10.3): where the time goes: perf on both pouches during 10 s of iperf3, before and after
sudo sh ch10-fast/netns.sh profile before
sudo sh ch10-fast/netns.sh profile pouch
# Step 5 (10.5 and 10.6): one improvement at a time, three 5-second iperf3 runs each
sudo sh ch10-fast/netns.sh steps
# Step 6 (10.7): the table: chapter 9's pouch, this chapter's, wireguard-go and the kernel, TCP and UDP, 5 runs each
sudo sh ch10-fast/netns.sh table
# Step 7 (10.7): pings, quiet and while iperf3 sends, through each of the four
sudo sh ch10-fast/netns.sh ping-load
# Step 8 (10.8): Manav copies, holds and drops letters while iperf3 sends; pouch with two workers each way
sudo FLAGS="--workers 2" sh ch10-fast/netns.sh manav
# Step 9 (10.7): pouch 0.10 against the kernel's WireGuard and wireguard-go, each way round: 5 pings and 5 s of TCP
sudo sh ch10-fast/netns.sh mix
# One run of your own: IMPL is before, pouch, wggo or kernel; extra pouch flags in FLAGS
sudo FLAGS="--batch 1" sh ch10-fast/netns.sh speed pouch tcp 10
```

Speeds change from run to run and with whatever else the Mac is doing: compare numbers only within one machine, run
back to back, and look at the spread as well as the middle.
