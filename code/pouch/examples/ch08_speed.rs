//! Chapter 8: what a stranger's letter 1 costs Raghav's box, without
//! cookies (mac1, then an X25519, then refused) and under load with
//! cookies (mac1, mac2, then a cookie reply made, nothing more). The
//! sending itself is not counted here; the lab VM's flood counts it.
//! Release build, five runs each, median and spread.
//!     cargo run -q --release --example ch08_speed

use std::hint::black_box;
use std::net::SocketAddr;
use std::time::Instant;

use pouch::cookie::Checker;
use pouch::keys::Random;
use pouch::noise::KeyPair;
use pouch::{blake2s, messages};

/// Microseconds per call of `f`, `n` calls a run, five runs: median,
/// fastest and slowest.
fn time(n: u32, mut f: impl FnMut()) -> (f64, f64, f64) {
    let mut runs: Vec<f64> = (0..5)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_secs_f64() * 1e6 / f64::from(n)
        })
        .collect();
    runs.sort_by(f64::total_cmp);
    (runs[2], runs[0], runs[4])
}

fn say(what: &str, (m, lo, hi): (f64, f64, f64)) -> f64 {
    println!(
        "{what}: median {m:.2} µs (fastest {lo:.2}, slowest {hi:.2}; 5 runs)"
    );
    m
}

fn main() {
    let raghav = KeyPair::from_private([2; 32]);
    // A stranger's letter 1, as Manav's flood makes it: a fitting mac1,
    // random bytes inside.
    let mut rng = Random::Seeded(8);
    let mut m = [0u8; 148];
    m[0] = 1;
    m[8..40].copy_from_slice(&rng.key());
    m[40..72].copy_from_slice(&rng.key());
    m[72..104].copy_from_slice(&rng.key());
    let key = messages::mac1_key(&raghav.public);
    let mac1 = blake2s::mac(&key, &m[..116]);
    m[116..132].copy_from_slice(&mac1);
    let from: SocketAddr = "203.0.113.7:40000".parse().expect("address");

    let old = say(
        "no cookies: mac1, then the X25519, then refused",
        time(2000, || {
            black_box(messages::read_initiation(&raghav, &m).is_err());
        }),
    );
    let mut checker = Checker::new(&raghav.public);
    let new = say(
        "under load: mac1, mac2, then a cookie reply made",
        time(20000, || {
            let ok = messages::mac1_fits(&m, &raghav.public)
                && !checker.mac2_fits(&m, from, 0, &mut rng);
            black_box(ok && checker.reply(&m, from, 0, &mut rng)[0] == 3);
        }),
    );
    println!(
        "one processor: about {:.0} strangers a second without cookies, \
         {:.0} with; each costs {:.1} times less",
        1e6 / old,
        1e6 / new,
        old / new
    );
}
