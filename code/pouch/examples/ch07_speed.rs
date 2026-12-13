//! Chapter 7: what a handshake costs, so what Raghav's "rekey every
//! second" costs, and what a stranger's letter 1 costs before it can be
//! refused. Release build, five runs each, median and spread.
//!     cargo run -q --release --example ch07_speed

use std::hint::black_box;
use std::time::Instant;

use pouch::messages;
use pouch::noise::KeyPair;
use pouch::{blake2s, x25519};

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// Microseconds per call of `f`, `n` calls a run, five runs.
fn time(n: u32, mut f: impl FnMut()) -> (f64, f64, f64) {
    let runs = (0..5)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_secs_f64() * 1e6 / f64::from(n)
        })
        .collect();
    median(runs)
}

fn say(what: &str, (m, lo, hi): (f64, f64, f64)) -> f64 {
    println!(
        "{what}: median {m:.2} µs (fastest {lo:.2}, slowest {hi:.2}; 5 runs)"
    );
    m
}

fn main() {
    let (si, sr) = (
        KeyPair::from_private([1; 32]),
        KeyPair::from_private([2; 32]),
    );
    let now = messages::timestamp(1_797_120_000, 0);
    let one = say(
        "one X25519",
        time(500, || {
            black_box(x25519::x25519(&[5; 32], &sr.public));
        }),
    );
    // A whole handshake, both sides: Ira's fresh key and letter 1,
    // Raghav's reading and letter 2, Ira's reading of it.
    let mut i = 0u8;
    let hs = say(
        "one whole handshake, both sides",
        time(200, || {
            i = i.wrapping_add(1);
            let e = KeyPair::from_private([i | 8; 32]);
            let (m1, mut ira) =
                messages::initiation(&si, &sr.public, e, 7, now).unwrap();
            let mut h = messages::read_initiation(&sr, &m1).unwrap();
            let er = KeyPair::from_private([i | 16; 32]);
            let (m2, _) = messages::response(&mut h, &er, 9).unwrap();
            black_box(messages::read_response(&mut ira, &si, 7, &m2).unwrap());
        }),
    );
    // A stranger's letter 1: mac1 is good (Raghav's public key is no
    // secret), the rest is junk. One X25519 before it can be refused.
    let (mut junk, _) = messages::initiation(
        &si,
        &sr.public,
        KeyPair::from_private([3; 32]),
        7,
        now,
    )
    .unwrap();
    for b in &mut junk[40..116] {
        *b ^= 0x5a;
    }
    let m = blake2s::mac(&messages::mac1_key(&sr.public), &junk[..116]);
    junk[116..132].copy_from_slice(&m);
    let e = messages::read_initiation(&sr, &junk).err().unwrap();
    println!("a stranger's letter 1 is refused: {e}");
    let forged = say(
        "refuse a stranger's letter 1 (mac1 fits, then one X25519)",
        time(500, || {
            black_box(messages::read_initiation(&sr, &junk).is_err());
        }),
    );
    println!(
        "  one X25519 is {:.0}% of it; one processor refuses about {:.0} \
         such letters a second",
        100.0 * one / forged,
        1e6 / forged
    );
    println!(
        "rekey every second: {hs:.0} µs of work a second, {:.3}% of one \
         processor; every 120 s: {:.4}%",
        hs / 1e4,
        hs / 120.0 / 1e4
    );
}
