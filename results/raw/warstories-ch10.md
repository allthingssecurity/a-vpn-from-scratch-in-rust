# War stories, chapter 10

## Four blocks at once, and only 15% faster

The first four-block ChaCha20 kept each of the 16 words as a row of four and did every step on the whole row, the
textbook layout for 128-bit vector registers. On the Mac it gained 15%. Reading the machine code showed why: the
helper that copied the starting state with `.map` was not inlined, and the keystream was XORed through a loop that
indexed four arrays. With `#[inline(always)]` on the small helpers, no `.map`, and one flattened XOR at the end, a
letter's ChaCha20 went from 1.84 µs to 1.25. The compiler still did not use vector registers: the gain is the four
independent sums overlapping in ordinary ones. Vector instructions by hand (`std::arch::aarch64`) need `unsafe`
blocks in Rust 1.100.1, checked with a test file on the Mac, and pouch keeps `unsafe` to its TUN files; so the chapter
says so and stays in plain Rust.

## `wait` waited for the wrong thing

The first `profile` run never finished. `netns.sh` started both pouches in the background, then iperf3 in the
background, ran perf, and called `wait`, meaning "wait for iperf3". In `sh`, a bare `wait` waits for every background
job, and the two pouches run until they are stopped. The VM sat there with two pouches and a finished iperf3 until
the processes were killed by hand. Both `profile` and `ping-load` now keep iperf3's process number (`client=$!`) and
`wait "$client"`.

## Two workers, slower than one

`--workers 2` seals and opens each batch on two threads. On the Mac's example (no network) two threads gave twice
the letters a second of one. In the lab VM, through iperf3, two workers gave less than one: the VM has 2 processors,
and they already run both pouches, both iperf3 programs and the kernel's share of every packet. A thread started per
batch only adds a queue for the same two processors. The default stayed at one worker, and the chapter shows the
loss instead of hiding the flag.

## wireguard-go's rows were empty

The first full table had no numbers for wireguard-go: `--- wggo, tcp` and nothing under it, with wireguard-go's
output thrown away. Both namespaces started wireguard-go with the same card name, `wg10go`, and wireguard-go keeps its
control socket at `/var/run/wireguard/NAME.sock`, a folder that `ip netns exec` does not separate. Two programs, one
socket name: `wg setconf` could not be sure which side it was talking to, and the script did not wait for the socket
either. Not proved line by line, because the output was gone; what is proved is the fix. Each side now has its own
name (`wg10i`, `wg10r`), its output goes to `wggo-NAME.txt`, and `netns.sh` waits up to 5 s for the socket. The next
run gave both wireguard-go rows, 5 runs each (3,574 Mbit/s TCP median), and `netns.sh mix` gave 5 of 5 pings each way.

## A run that stopped without a word

The first full `run.sh` stopped in the middle of `ping-load` and left an empty log and an empty `vm.log`. It had been
started with `nohup` from a shell that ended while it ran; the most likely cause is that the shell's end took the
`limactl shell` session down with it, though nothing was left to prove it. The second was started as a background job
that the session kept, and ran to the end. The VM was left clean both times (no namespaces, no pouch), because every mode starts with `down`.
