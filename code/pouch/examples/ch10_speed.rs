//! Chapter 10: how fast pouch seals and opens letters inside one process,
//! with no network, no TUN and no system calls: only the sums and the
//! copies. Chapter 9's way (kept in `chapter9` below, from the functions
//! pouch still has) against chapter 10's, part by part, then with several
//! threads.
//!
//!   cargo run --release --example ch10_speed [-- --runs 5 --secs 0.4]
//!
//! Every number is letters of 1,420 bytes (the tunnel's MTU) under one
//! key; each line is the median of the runs, with the slowest and the
//! fastest. A timing, not a test: it changes from run to run, and with
//! whatever else the machine is doing.

use std::hint::black_box;
use std::time::Instant;

use pouch::{aead, chacha20, poly1305, transport};

const PACKET: usize = 1420;

/// Chapter 9's sealing path, as pouch 0.9 ran it: a new buffer for the
/// header, one for the padded packet, one for the sealed bytes, one for
/// Poly1305's input; ChaCha20 one block at a time; Poly1305 with five
/// 26-bit limbs.
mod chapter9 {
    use pouch::{aead, chacha20, poly1305, transport};

    fn tag_of(otk: &[u8; 32], sealed: &[u8]) -> [u8; 16] {
        let pad = |n: usize| vec![0u8; (16 - n % 16) % 16];
        let mut m = Vec::with_capacity(sealed.len() + 46);
        m.extend_from_slice(sealed);
        m.extend(pad(sealed.len()));
        m.extend_from_slice(&0u64.to_le_bytes());
        m.extend_from_slice(&(sealed.len() as u64).to_le_bytes());
        poly1305::tag_26bit(otk, &m)
    }

    pub fn seal(key: &[u8; 32], counter: u64, packet: &[u8]) -> Vec<u8> {
        let mut msg = vec![0u8; transport::HEADER_LEN];
        msg[0] = transport::TRANSPORT;
        msg[8..16].copy_from_slice(&counter.to_le_bytes());
        let mut padded = packet.to_vec();
        padded.resize(transport::padded_len(packet.len(), 1420), 0);
        let nonce = aead::counter_nonce(counter);
        let mut out = padded.to_vec();
        chacha20::xor_keystream_one_by_one(key, 1, &nonce, &mut out);
        let tag = tag_of(&aead::poly_key(key, &nonce), &out);
        out.extend_from_slice(&tag);
        msg.extend(out);
        msg
    }

    pub fn open(key: &[u8; 32], msg: &[u8]) -> Option<Vec<u8>> {
        let o = transport::outside(msg).ok()?;
        let nonce = aead::counter_nonce(o.counter);
        let (sealed, tag) = msg[16..].split_at(msg.len() - 32);
        let want = tag_of(&aead::poly_key(key, &nonce), sealed);
        if !aead::same(&want, tag) {
            return None;
        }
        let mut plain = sealed.to_vec();
        chacha20::xor_keystream_one_by_one(key, 1, &nonce, &mut plain);
        Some(plain)
    }
}

struct Opts {
    runs: usize,
    secs: f64,
}

/// Run `f` for `secs` seconds, `runs` times; letters a second per run.
fn rate(o: &Opts, mut f: impl FnMut(u64)) -> Vec<f64> {
    let mut out = Vec::new();
    for _ in 0..o.runs {
        let t = Instant::now();
        let mut n = 0u64;
        while t.elapsed().as_secs_f64() < o.secs {
            for _ in 0..64 {
                f(n);
                n += 1;
            }
        }
        out.push(n as f64 / t.elapsed().as_secs_f64());
    }
    out
}

/// Median, slowest, fastest.
fn spread(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// One line: microseconds a letter, and MB/s of packet bytes.
fn line(label: &str, v: Vec<f64>) -> f64 {
    let (m, lo, hi) = spread(v);
    println!(
        "{label:<44} {:6.2} us a letter ({:.2} to {:.2}), {:5.0} MB/s",
        1e6 / m,
        1e6 / hi,
        1e6 / lo,
        m * PACKET as f64 / 1e6
    );
    1e6 / m
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |k: &str, d: f64| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let o = Opts {
        runs: get("--runs", 5.0) as usize,
        secs: get("--secs", 0.4),
    };
    let key = [0x42u8; 32];
    let mut packet = vec![0u8; PACKET];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(PACKET as u16).to_be_bytes());
    let padded = transport::padded_len(PACKET, PACKET); // 1420: no pad
    let nonce = aead::counter_nonce(7);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    println!(
        "ch10_speed: {PACKET}-byte packets ({padded} sealed), {} runs of \
         {} s, median (fastest to slowest); {threads} processors",
        o.runs, o.secs
    );

    println!("-- sealing, part by part");
    let mut buf = vec![0u8; padded];
    let c9 = line(
        "ChaCha20, one block at a time (chapter 9)",
        rate(&o, |_| {
            chacha20::xor_keystream_one_by_one(&key, 1, &nonce, &mut buf);
            black_box(aead::poly_key(&key, &nonce));
        }),
    );
    let c10 = line(
        "ChaCha20, four blocks at once (chapter 10)",
        rate(&o, |_| {
            chacha20::xor_keystream(&key, 1, &nonce, &mut buf);
            black_box(aead::poly_key(&key, &nonce));
        }),
    );
    let input = vec![0x5au8; padded.div_ceil(16) * 16 + 16];
    let p9 = line(
        "Poly1305, five 26-bit limbs (chapter 9)",
        rate(&o, |_| {
            black_box(poly1305::tag_26bit(&key, black_box(&input)));
        }),
    );
    let p10 = line(
        "Poly1305, three 64-bit limbs (chapter 10)",
        rate(&o, |_| {
            black_box(poly1305::tag(&key, black_box(&input)));
        }),
    );

    println!("-- a whole letter");
    let s9 = line(
        "seal, chapter 9's way",
        rate(&o, |n| {
            black_box(chapter9::seal(&key, n, black_box(&packet)));
        }),
    );
    let mut out = Vec::new();
    let s10 = line(
        "seal, chapter 10's way (one buffer, kept)",
        rate(&o, |n| {
            transport::seal_into(&key, 1, n, &packet, PACKET, &mut out)
                .unwrap();
            black_box(&out);
        }),
    );
    let letter = chapter9::seal(&key, 7, &packet);
    let o9 = line(
        "open, chapter 9's way",
        rate(&o, |_| {
            black_box(chapter9::open(&key, black_box(&letter)).unwrap());
        }),
    );
    let mut m = letter.clone();
    let o10 = line(
        "open, chapter 10's way (in place)",
        rate(&o, |_| {
            m.copy_from_slice(&letter); // a fresh letter, as recv gives
            black_box(transport::open_in_place(&key, &mut m).unwrap());
        }),
    );
    println!(
        "where a seal's time went: chapter 9: ChaCha20 {c9:.2} us, \
         Poly1305 {p9:.2} us, buffers and copies {:.2} us; chapter 10: \
         ChaCha20 {c10:.2} us, Poly1305 {p10:.2} us, buffers and copies \
         {:.2} us",
        (s9 - c9 - p9).max(0.0),
        (s10 - c10 - p10).max(0.0)
    );
    println!(
        "seal {:.1} times as fast, open {:.1} times",
        s9 / s10,
        o9 / o10
    );

    println!("-- several threads, each sealing its own letters");
    for t in [1, 2, 4].into_iter().filter(|&t| t <= threads) {
        let per: Vec<f64> = (0..o.runs)
            .map(|_| {
                std::thread::scope(|s| {
                    let hs: Vec<_> = (0..t)
                        .map(|_| {
                            s.spawn(|| {
                                let one = Opts {
                                    runs: 1,
                                    secs: o.secs,
                                };
                                let mut out = Vec::new();
                                rate(&one, |n| {
                                    transport::seal_into(
                                        &key, 1, n, &packet, PACKET, &mut out,
                                    )
                                    .unwrap();
                                    black_box(&out);
                                })[0]
                            })
                        })
                        .collect();
                    hs.into_iter().map(|h| h.join().unwrap()).sum()
                })
            })
            .collect();
        let (med, lo, hi) = spread(per);
        println!(
            "{t} thread(s): {:7.0} letters a second ({:.0} to {:.0}), \
             {:5.0} MB/s",
            med,
            lo,
            hi,
            med * PACKET as f64 / 1e6
        );
    }
}
