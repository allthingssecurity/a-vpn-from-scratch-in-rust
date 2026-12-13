//! How fast pouch seals and opens, on this machine, in this build.
//!     cargo run -q --release --example ch03_speed
//! Five runs of each size, one after another; each run seals (then opens)
//! 32 MiB in cards of that size. Prints the median MB/s (1 MB = 10^6
//! bytes) and the slowest and fastest run. A laptop's speed moves with
//! its temperature and whatever else it is doing: compare these numbers
//! only with each other.

use std::time::Instant;

use pouch::aead;

const TOTAL: usize = 32 << 20;
const RUNS: usize = 5;

fn mbps(bytes: usize, secs: f64) -> f64 {
    bytes as f64 / secs / 1e6
}

fn main() {
    let key: [u8; 32] = core::array::from_fn(|i| 0x50 + i as u8);
    for size in [84, 1448, 65536] {
        let plain = vec![0x2au8; size];
        let cards = TOTAL / size;
        let sealed = aead::seal(&key, &aead::counter_nonce(0), &[], &plain);
        let (mut s, mut o) = (Vec::new(), Vec::new());
        for _ in 0..RUNS {
            let t = Instant::now();
            for n in 0..cards as u64 {
                let c = aead::seal(&key, &aead::counter_nonce(n), &[], &plain);
                std::hint::black_box(c);
            }
            s.push(mbps(cards * size, t.elapsed().as_secs_f64()));
            let t = Instant::now();
            for _ in 0..cards {
                let nonce = aead::counter_nonce(0);
                let p = aead::open(&key, &nonce, &[], &sealed).unwrap();
                std::hint::black_box(p);
            }
            o.push(mbps(cards * size, t.elapsed().as_secs_f64()));
        }
        for (what, v) in [("seal", &mut s), ("open", &mut o)] {
            v.sort_by(f64::total_cmp);
            println!(
                "{what} {size:>5}-byte cards: median {:.0} MB/s \
                 (slowest {:.0}, fastest {:.0}; {RUNS} runs of {} MiB)",
                v[RUNS / 2],
                v[0],
                v[RUNS - 1],
                TOTAL >> 20
            );
        }
    }
}
