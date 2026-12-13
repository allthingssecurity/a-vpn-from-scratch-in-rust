//! Chapter 6: what a letter costs, and what the quick fixes cost. Release
//! build, five runs each, median and spread, on whatever machine runs it.
//!     cargo run -q --release --example ch06_speed
//! - sealing and opening one letter (84 and 1,440 bytes);
//! - refusing a copied letter (open, then the window) against refusing a
//!   copied letter 1 (mac1, then two X25519 before the clock says "old");
//! - Raghav's "remember every counter": the process's memory (RSS, from
//!   `ps`) before and after 10,000,000 counters, against the window's
//!   1,032 bytes.

use std::collections::HashSet;
use std::hint::black_box;
use std::time::Instant;

use pouch::messages;
use pouch::noise::KeyPair;
use pouch::replay::Replay;
use pouch::transport;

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

fn say(what: &str, (m, lo, hi): (f64, f64, f64)) {
    println!(
        "{what}: median {m:.2} µs (fastest {lo:.2}, slowest {hi:.2}; 5 runs)"
    );
}

fn rss_kib() -> u64 {
    let pid = std::process::id().to_string();
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("a number")
}

fn main() {
    let key = [7u8; 32];
    for len in [84usize, 1440] {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        let mut c = 0u64;
        say(
            &format!("seal one {len}-byte packet"),
            time(20_000, || {
                c += 1;
                black_box(transport::seal(&key, 1, c, &p, 1440).unwrap());
            }),
        );
        let m = transport::seal(&key, 1, 0, &p, 1440).unwrap();
        say(
            &format!("open one {}-byte letter", m.len()),
            time(20_000, || {
                black_box(transport::open(&key, &m).unwrap());
            }),
        );
    }

    // A copy of a letter already taken: open it, then the window refuses.
    let m = transport::seal(&key, 1, 0, &[], 1440).unwrap();
    let mut w = Replay::new();
    w.check(0);
    say(
        "refuse a copied letter (open, then the window)",
        time(20_000, || {
            let _ = black_box(transport::open(&key, &m));
            black_box(w.check(0));
        }),
    );

    // A copy of letter 1: mac1 fits, two X25519, then the clock is old.
    let (si, sr) = (
        KeyPair::from_private([1; 32]),
        KeyPair::from_private([2; 32]),
    );
    let now = messages::timestamp(1_797_120_000, 0);
    let (m1, _) = messages::initiation(
        &si,
        &sr.public,
        KeyPair::from_private([3; 32]),
        7,
        now,
    )
    .unwrap();
    say(
        "refuse a copied letter 1 (mac1, two X25519, the clock)",
        time(500, || {
            let h = messages::read_initiation(&sr, &m1).unwrap();
            black_box(h.timestamp <= now);
        }),
    );

    // Raghav's notebook of every counter ever seen.
    let before = rss_kib();
    let mut seen = HashSet::new();
    for c in 0..10_000_000u64 {
        seen.insert(c);
    }
    let after = rss_kib();
    println!(
        "remember every counter: {} counters, memory {} KiB before, {} KiB after: {} MiB more",
        seen.len(),
        before,
        after,
        (after - before) / 1024
    );
    println!(
        "the window: {} bytes, for any number of letters",
        std::mem::size_of::<Replay>()
    );
}
