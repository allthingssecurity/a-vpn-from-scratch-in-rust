//! How fast pouch's fingerprint machine runs, on this machine, in this
//! build.
//!     cargo run -q --release --example ch04_speed
//! BLAKE2s over 32 MiB in pieces of three sizes, then HMAC and Kdf2 on
//! small inputs (as the tunnel uses them), five runs each, one after
//! another. Prints the median and the slowest and fastest run. A laptop's
//! speed moves with its temperature and whatever else it is doing:
//! compare these numbers only with each other.

use std::time::Instant;

use pouch::{blake2s, hmac, kdf};

const TOTAL: usize = 32 << 20;
const RUNS: usize = 5;
const CALLS: usize = 200_000;

fn report(what: &str, unit: &str, mut v: Vec<f64>) {
    v.sort_by(f64::total_cmp);
    println!(
        "{what}: median {:.0} {unit} (slowest {:.0}, fastest {:.0}; \
         {RUNS} runs)",
        v[RUNS / 2],
        v[0],
        v[RUNS - 1]
    );
}

fn main() {
    for size in [64, 1448, 65536] {
        let data = vec![0x2au8; size];
        let n = TOTAL / size;
        let mut v = Vec::new();
        for _ in 0..RUNS {
            let t = Instant::now();
            for _ in 0..n {
                std::hint::black_box(blake2s::hash(&data));
            }
            v.push((n * size) as f64 / t.elapsed().as_secs_f64() / 1e6);
        }
        report(&format!("BLAKE2s {size:>5}-byte pieces"), "MB/s", v);
    }
    let key = [7u8; 32];
    let mut v = Vec::new();
    for _ in 0..RUNS {
        let t = Instant::now();
        for i in 0..CALLS {
            std::hint::black_box(hmac::hmac(&key, &i.to_le_bytes()));
        }
        v.push(CALLS as f64 / t.elapsed().as_secs_f64());
    }
    report("HMAC-BLAKE2s, 8-byte message", "per second", v);
    let salt = [9u8; 16];
    let mut v = Vec::new();
    for _ in 0..RUNS {
        let t = Instant::now();
        for _ in 0..CALLS {
            std::hint::black_box(kdf::kdf2(&salt, &key));
        }
        v.push(CALLS as f64 / t.elapsed().as_secs_f64());
    }
    report("Kdf2, 16-byte salt, 32-byte secret", "per second", v);
}
