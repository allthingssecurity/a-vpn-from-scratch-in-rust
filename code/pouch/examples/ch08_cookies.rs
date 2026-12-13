//! Chapter 8: a cookie and a cookie reply worked through, with the book's
//! seeded randomness and test keys, so every byte matches the lab's runs
//! and `byhand.py`. Then the draft's HChaCha20 vector, and the sizes.
//!     cargo run -q --release --example ch08_cookies

use std::net::SocketAddr;

use pouch::cookie::{self, Checker};
use pouch::keys::{Random, unbase64};
use pouch::messages;
use pouch::noise::KeyPair;
use pouch::xchacha;

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<(), String> {
    // Chapter 5's TEST KEYS (code/ch08-cookies/netns.sh): never for real.
    let ira = KeyPair::from_private(unbase64(
        "eJL2xpN85AKNvFtiNQNXtQ3V4BwWmFvca0+6actgqHw=",
    )?);
    let raghav = unbase64("2XfeuJDoB2vdBr4JY09+ZyjAyT/zEOd+bcJeyDznPiU=")?;
    // Ira's first letter 1, as `pouch up` writes it with POUCH_SEED
    // 20261213 and POUCH_NOW 1797120000: the sender index, then the
    // one-day key, from the seeded source.
    let mut ira_rng = Random::Seeded(20_261_213);
    let sender = ira_rng.index();
    let e = KeyPair::from_private(ira_rng.key());
    let now = messages::timestamp(1_797_120_000, 0);
    let (m1, _) = messages::initiation(&ira, &raghav, e, sender, now)?;
    println!("§8.2 Ira's letter 1: sender index {sender:#010x}");
    println!("§8.2 its mac1: {}", hexs(&m1[116..132]));

    // Raghav's side: his seeded source (POUCH_SEED + 1) makes the secret
    // first, then the reply's nonce.
    let mut rng = Random::Seeded(20_261_214);
    let mut checker = Checker::new(&raghav);
    let from: SocketAddr = "192.0.2.1:51820".parse().expect("address");
    let reply = checker.reply(&m1, from, 0, &mut rng);
    let mut again = Random::Seeded(20_261_214);
    println!("§8.2 the secret: {}", hexs(&again.key()));
    for a in ["192.0.2.1:51820", "192.0.2.1:40000", "192.0.2.3:51820"] {
        let a: SocketAddr = a.parse().expect("address");
        let bytes = cookie::address_bytes(a, false);
        let c = checker.cookie(a, 0, &mut rng);
        println!("§8.2 {a}: {} -> cookie {}", hexs(&bytes), hexs(&c));
    }
    let key = cookie::cookie_key(&raghav);
    println!(
        "§8.3 the cookie key, Hash(\"cookie--\" ‖ Raghav's public key): {}",
        hexs(&key)
    );
    println!("§8.3 the nonce: {}", hexs(&reply[8..32]));
    let (sub, n) = xchacha::subkey_and_nonce(
        &key,
        reply[8..32].try_into().expect("24 bytes"),
    );
    println!("§8.4 HChaCha20(key, nonce bytes 0-15): {}", hexs(&sub));
    println!("§8.4 ChaCha20's 12-byte nonce: {}", hexs(&n));
    println!("§8.3 the cookie, sealed: {}", hexs(&reply[32..]));
    for (i, chunk) in reply.chunks(16).enumerate() {
        println!(
            "§8.3 the reply, bytes {:2}-{:2}: {}",
            16 * i,
            16 * i + 15,
            hexs(chunk)
        );
    }
    let k: [u8; 32] = std::array::from_fn(|i| i as u8);
    let nonce = [
        0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27,
    ];
    println!(
        "§8.4 draft 2.2.1: HChaCha20(00..1f, 000000090000004a0000000031415927) = {}",
        hexs(&xchacha::hchacha20(&k, &nonce))
    );
    let sizes: Vec<String> =
        cookie::FIELDS.iter().map(|f| f.1.to_string()).collect();
    println!(
        "§8.3 a cookie reply: {} = {} bytes",
        sizes.join(" + "),
        cookie::FIELDS.iter().map(|f| f.1).sum::<usize>()
    );
    Ok(())
}
