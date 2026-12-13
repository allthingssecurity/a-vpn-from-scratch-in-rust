//! What one post-quantum round costs on this machine, in this build: the
//! three ML-KEM-768 steps (pqpsk.rs, the vendored bedrock), the key for
//! the slot, and, for scale, one X25519 and one whole handshake.
//!     cargo run -q --release --example ch15_speed
//! Five runs of each, one after another; prints the median and the
//! slowest and fastest run. A laptop's speed moves with its temperature
//! and whatever else it is doing: compare these numbers only with each
//! other.

use std::time::Instant;

use pouch::keys::{Random, test_key};
use pouch::messages;
use pouch::noise::KeyPair;
use pouch::pqpsk;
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

/// Time `f`, `n` calls per run, in µs per call.
fn time(n: usize, mut f: impl FnMut()) -> Vec<f64> {
    (0..RUNS)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_secs_f64() * 1e6 / n as f64
        })
        .collect()
}

fn main() {
    let mut rng = Random::Seeded(20261213);
    let b = pqpsk::keygen(&mut rng);
    let (ss, ct) = pqpsk::encaps(&b.ek, &mut rng).unwrap();
    report(
        "ML-KEM-768 keygen (Raghav)",
        time(200, || {
            std::hint::black_box(pqpsk::keygen(&mut rng));
        }),
    );
    report(
        "ML-KEM-768 encaps (Ira)",
        time(200, || {
            std::hint::black_box(pqpsk::encaps(&b.ek, &mut rng).unwrap());
        }),
    );
    report(
        "ML-KEM-768 decaps (Raghav)",
        time(200, || {
            std::hint::black_box(pqpsk::decaps(&b, &ct).unwrap());
        }),
    );
    report(
        "the key for the slot, Kdf1",
        time(2000, || {
            std::hint::black_box(pqpsk::derive(&ss, &[1; 32], &[2; 32], 1));
        }),
    );
    let k = [0x42u8; 32];
    report(
        "one X25519, for scale",
        time(2000, || {
            std::hint::black_box(x25519::public_key(&k));
        }),
    );
    let si = KeyPair::from_private(test_key("ira", "20261213"));
    let sr = KeyPair::from_private(test_key("raghav", "20261213"));
    let mut i = 0;
    report(
        "one whole handshake, both sides, for scale",
        time(200, || {
            i += 1;
            let ei = KeyPair::from_private(rng.key());
            let er = KeyPair::from_private(rng.key());
            let now = messages::timestamp(1_797_120_000 + i, 0);
            let (m1, mut ira) =
                messages::initiation(&si, &sr.public, ei, 1, now).unwrap();
            let mut hello = messages::read_initiation(&sr, &m1).unwrap();
            let (m2, _) = messages::response(&mut hello, &er, 2).unwrap();
            let s = messages::read_response(&mut ira, &si, 1, &m2).unwrap();
            std::hint::black_box(s);
        }),
    );
}
