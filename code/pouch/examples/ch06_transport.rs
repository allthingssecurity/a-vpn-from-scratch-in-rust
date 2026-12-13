//! Chapter 6's letters in one process, one labelled line per step: an
//! 84-byte ping sealed as a transport letter, field by field; padding for
//! a few sizes; the tiny ring of 3 blocks of 4 bits; the real window's
//! edges; and Manav's schedule of copies, held letters and drops, judged
//! by the window and by Raghav's two quick fixes.
//!     cargo run -q --release --example ch06_transport
//! Everything is fixed: the key is Ira's send key from chapter 5's run
//! (test keys from the book's seed), the receiver index is Raghav's index
//! from that run, and the ping is built by hand. byhand.py recomputes every
//! line in Python.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};

use pouch::packet;
use pouch::replay::{Replay, Verdict, Window};
use pouch::transport::{self, OVERHEAD};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

/// The 84-byte ping from 10.9.0.1 to 10.9.0.2: a 20-byte IPv4 header, an
/// 8-byte ICMP header (echo request, id 0x0b0b, sequence 1) and 56 bytes
/// of data 0, 1, 2, ..., 55; both sums filled in.
fn ping() -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0, 0x0b, 0x0b, 0, 1];
    icmp.extend(0u8..56);
    let from = SocketAddrV4::new(Ipv4Addr::new(10, 9, 0, 1), 0);
    let to = SocketAddrV4::new(Ipv4Addr::new(10, 9, 0, 2), 0);
    let mut p = packet::build(from, to, &icmp);
    // packet::build makes a UDP card: make it ICMP and redo the sums.
    p.truncate(20);
    p.extend(&icmp);
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[9] = packet::PROTO_ICMP;
    packet::redo_sums(&mut p);
    p
}

/// A ring's bits, block by block, lowest counter first.
fn ring<const B: usize, const N: u64>(w: &Window<B, N>) -> String {
    let blocks: Vec<String> = w
        .blocks()
        .iter()
        .map(|b| {
            (0..N)
                .map(|i| if b >> i & 1 == 1 { '1' } else { '0' })
                .collect()
        })
        .collect();
    blocks.join(" ")
}

fn word(v: Verdict) -> &'static str {
    match v {
        Verdict::New => "new, taken",
        Verdict::Late => "late, inside the window, taken",
        Verdict::Copy => "seen before: refused",
        Verdict::TooOld => "older than the window: refused",
        Verdict::OverLimit => "past the limit: refused",
    }
}

/// Manav's schedule for letters 1..=n (letter k carries counter k - 1):
/// every 11th dropped, every 7th held back until the next, every 5th
/// sent twice. The counters in the order they arrive.
fn manav(n: u64) -> Vec<u64> {
    let (mut out, mut held) = (vec![], None);
    for k in 1..=n {
        let c = k - 1;
        if k % 11 == 0 {
            continue;
        }
        if k % 7 == 0 {
            held = Some(c);
            continue;
        }
        out.push(c);
        if k % 5 == 0 {
            out.push(c);
        }
        if let Some(h) = held.take() {
            out.push(h);
        }
    }
    out
}

fn main() {
    // 6.1: the letter.
    let key = unhex32(
        "1ab0ea20c156596d82c0ba8b274404cdbbb146bf9d2413c5379d1c34f8e0b46f",
    );
    let receiver = 0x3367_c675; // Raghav's index, 75c66733 on the wire
    let p = ping();
    println!("§6.1 the ping, {} bytes: {}", p.len(), packet::describe(&p));
    println!("§6.1 the ping's bytes: {}", hex(&p));
    let mtu = 1500 - 20 - 8 - OVERHEAD;
    let msg = transport::seal(&key, receiver, 0, &p, mtu).unwrap();
    println!("§6.1 letter, {} bytes, type {}:", msg.len(), msg[0]);
    println!("§6.1     0 type (1): {}", hex(&msg[..1]));
    println!("§6.1     1 reserved (3): {}", hex(&msg[1..4]));
    println!("§6.1     4 receiver index (4): {}", hex(&msg[4..8]));
    println!("§6.1     8 counter (8): {}", hex(&msg[8..16]));
    let n = msg.len();
    println!(
        "§6.1    16 packet, sealed ({}): {}",
        n - 32,
        hex(&msg[16..n - 16])
    );
    println!("§6.1  {:4} seal (16): {}", n - 16, hex(&msg[n - 16..]));
    let inside = transport::open(&key, &msg).unwrap();
    println!(
        "§6.1 opened: {} bytes, the last {} zeros: {}",
        inside.len(),
        inside.len() - p.len(),
        hex(&inside[p.len()..])
    );
    let again = transport::seal(&key, receiver, 1, &p, mtu).unwrap();
    println!("§6.1 the same ping, counter 1: {}", hex(&again[16..32]));
    let empty = transport::seal(&key, receiver, 2, &[], mtu).unwrap();
    println!(
        "§6.1 the empty letter, counter 2, {} bytes: {}",
        empty.len(),
        hex(&empty)
    );

    // 6.2: padding.
    println!("§6.2 the MTU inside: 1500 - 20 - 8 - {OVERHEAD} = {mtu}");
    for len in [0, 1, 28, 84, 85, 100, 1000, 1439, 1440] {
        let pad = transport::padded_len(len, mtu);
        println!(
            "§6.2 packet {len:4} -> sealed at {pad:4} -> letter {:4} -> wire {:4}",
            pad + OVERHEAD,
            pad + OVERHEAD + 28
        );
    }

    // 6.4: the tiny ring, 3 blocks of 4 bits, a window of 8.
    let mut tiny = Window::<3, 4>::new();
    println!(
        "§6.4 tiny ring: 3 blocks of 4 bits, window (3 - 1) x 4 = {}",
        Window::<3, 4>::SIZE
    );
    for c in [0, 1, 2, 4, 3, 3, 9, 5, 1, 12, 6, 1] {
        let v = tiny.check(c);
        println!(
            "§6.4 counter {c:2}: {:31} top {:2}  ring {}",
            word(v),
            tiny.top(),
            ring(&tiny)
        );
    }

    // 6.5: the real window's edges.
    println!(
        "§6.5 the real ring: 128 blocks of 64 bits = {} bits, {} bytes; window (128 - 1) x 64 = {}",
        128 * 64,
        128 * 8,
        Replay::SIZE
    );
    let mut w = Replay::new();
    for c in [0, 1, 1, 9000, 9000 - 8128, 9000 - 8129, 9000 - 8127, 5] {
        println!("§6.5 counter {c:5}: {}", word(w.check(c)));
    }
    println!(
        "§6.5 the limit: 2^64 - 2^13 - 1 = {}",
        transport::COUNTER_LIMIT
    );

    // 6.9 and 6.10: Manav's schedule, twenty letters.
    let arrive = manav(20);
    let list: Vec<String> = arrive.iter().map(u64::to_string).collect();
    println!(
        "§6.9 Manav's twenty letters arrive as counters: {}",
        list.join(" ")
    );
    let mut w = Replay::new();
    let (mut taken, mut late, mut copies) = (0, 0, 0);
    for &c in &arrive {
        match w.check(c) {
            Verdict::New => taken += 1,
            Verdict::Late => late += 1,
            _ => copies += 1,
        }
    }
    println!(
        "§6.9 the window: {} taken ({late} of them late), {copies} copies refused, 1 never came",
        taken + late
    );
    let (mut top, mut kept, mut lost) = (None, 0, vec![]);
    for &c in &arrive {
        match top {
            Some(t) if c <= t => lost.push(c),
            _ => {
                top = Some(c);
                kept += 1;
            }
        }
    }
    let mut first = HashSet::new();
    let genuine: Vec<String> = lost
        .iter()
        .filter(|&&c| {
            first.insert(c) && arrive.iter().filter(|&&a| a == c).count() == 1
        })
        .map(u64::to_string)
        .collect();
    println!(
        "§6.10 greater only: {kept} taken, {} refused, of them genuine letters lost: {}",
        lost.len(),
        genuine.join(" ")
    );
    let mut seen = HashSet::new();
    let refused = arrive.iter().filter(|&&c| !seen.insert(c)).count();
    println!(
        "§6.10 remember every counter: {} taken, {refused} refused, {} numbers kept",
        arrive.len() - refused,
        seen.len()
    );
}
