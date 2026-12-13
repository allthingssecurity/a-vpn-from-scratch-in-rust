//! What a handshake costs on this machine, in this build, with both sides
//! in one process (no network): X25519 alone, then whole handshakes, each
//! with fresh ephemeral keys from the seeded source.
//!     cargo run -q --release --example ch05_speed
//! Five runs each, one after another; prints the median and the slowest
//! and fastest run. A laptop's speed moves with its temperature and
//! whatever else it is doing: compare these numbers only with each other.

use std::time::Instant;

use pouch::keys::{Random, test_key};
use pouch::messages;
use pouch::noise::KeyPair;
use pouch::x25519;

const RUNS: usize = 5;

fn report(what: &str, mut v: Vec<f64>) {
    v.sort_by(f64::total_cmp);
    println!(
        "{what}: median {:.0} µs (slowest {:.0}, fastest {:.0}; {RUNS} runs)",
        v[RUNS / 2],
        v[RUNS - 1],
        v[0]
    );
}

fn main() {
    let k = [0x42u8; 32];
    let mut v = Vec::new();
    for _ in 0..RUNS {
        let n = 2000;
        let t = Instant::now();
        for _ in 0..n {
            std::hint::black_box(x25519::public_key(&k));
        }
        v.push(t.elapsed().as_secs_f64() * 1e6 / n as f64);
    }
    report("one X25519", v);

    let si = KeyPair::from_private(test_key("ira", "20261213"));
    let sr = KeyPair::from_private(test_key("raghav", "20261213"));
    let mut rng = Random::Seeded(20261213);
    let mut v = Vec::new();
    for _ in 0..RUNS {
        let n = 200;
        let t = Instant::now();
        for i in 0..n {
            let ei = KeyPair::from_private(rng.key());
            let er = KeyPair::from_private(rng.key());
            let now = messages::timestamp(1_797_120_000 + i, 0);
            let (m1, mut ira) =
                messages::initiation(&si, &sr.public, ei, 1, now).unwrap();
            let mut hello = messages::read_initiation(&sr, &m1).unwrap();
            let (m2, _) = messages::response(&mut hello, &er, 2).unwrap();
            let s = messages::read_response(&mut ira, &si, 1, &m2).unwrap();
            std::hint::black_box(s);
        }
        v.push(t.elapsed().as_secs_f64() * 1e6 / n as f64);
    }
    report("one whole handshake, both sides", v);
}
