//! Chapter 4's fingerprints on real bytes, one labelled line per step.
//!     cargo run -q --release --example ch04_fingerprint
//! Everything here is fixed (no randomness): the secret and the two salts
//! are TEST VALUES made for the book from FIXED_SEED 20261213 (splitmix64,
//! code/lab/env.sh). byhand.py recomputes every line with Python's own
//! hashlib and hmac.

use pouch::blake2s::{self, Blake2s};
use pouch::{aead, hmac, kdf};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn spaced(b: &[u8]) -> String {
    let s: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    s.join(" ")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The typed secret and two starts' salts: test values, never real.
const SECRET: &str =
    "1cddb9903bafa492fbc4a107e4888f1829d86f347126e516cd709afa70b87ee6";
const SALT_A: &str = "a0c21c1e1270c59085be7151004da0d9";
const SALT_B: &str = "866c93ceea9675f54a8dbc855c9c2035";

fn main() {
    // 4.1: one letter changed, a whole new print.
    let a = blake2s::hash(b"send revati-v3.pdf");
    let b = blake2s::hash(b"send revati-v1.pdf");
    println!("§4.1 print of 'send revati-v3.pdf': {}", hex(&a));
    println!("§4.1 print of 'send revati-v1.pdf': {}", hex(&b));
    let bits: u32 = a.iter().zip(&b).map(|(x, y)| (x ^ y).count_ones()).sum();
    println!("§4.1 bits that differ: {bits} of 256");

    // 4.3: RFC 7693's Appendix B.
    println!("§4.3 BLAKE2s('abc'): {}", spaced(&blake2s::hash(b"abc")));

    // 4.4: a keyed print, 16 bytes; another key, another print.
    let ring = b"dadaji's seal ring";
    let m1 = blake2s::mac(ring, b"send revati-v3.pdf");
    let m2 = blake2s::mac(b"Manav's guess", b"send revati-v3.pdf");
    println!("§4.4 keyed with dadaji's ring, 16 bytes: {}", hex(&m1));
    println!("§4.4 keyed with Manav's guess:          {}", hex(&m2));

    // 4.5: Raghav's quick fix, Hash(secret ‖ message), and Manav's attempt
    // to carry on from the print as if it were the state half-way through.
    let secret = unhex(SECRET);
    let msg = b"send revati-v3.pdf";
    let mut both = secret.clone();
    both.extend_from_slice(msg);
    let tag = blake2s::hash(&both);
    println!("§4.5 Raghav's tag, Hash(secret ‖ message): {}", hex(&tag));
    let extra = b" and the bank file";
    let mut h: [u32; 8] = core::array::from_fn(|i| {
        u32::from_le_bytes(tag[4 * i..4 * i + 4].try_into().unwrap())
    });
    let mut block = [0u8; 64];
    block[..extra.len()].copy_from_slice(extra);
    blake2s::compress(&mut h, &block, 64 + extra.len() as u64, true);
    let forged: Vec<u8> = h.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut longer = both.clone();
    longer.resize(64, 0); // what Manav claims: the first block, padded
    longer.extend_from_slice(extra);
    let real = blake2s::hash(&longer);
    println!(
        "§4.5 Manav carries on from the tag:        {}",
        hex(&forged)
    );
    println!("§4.5 the real print of the longer message: {}", hex(&real));
    println!(
        "§4.5 same? {}: the tag came out of the final-block step",
        if forged == real.to_vec() { "yes" } else { "no" }
    );

    // 4.6: HMAC by hand: the pads, the inner print, the outer one.
    let key = b"test-key";
    let k = hmac::key_block(key);
    let ipad: Vec<u8> = k[..8].iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k[..8].iter().map(|b| b ^ 0x5c).collect();
    println!("§4.6 key 'test-key': {} + 56 zero bytes", spaced(&k[..8]));
    println!("§4.6 XOR 0x36 (inside):  {} 36 36 ...", spaced(&ipad));
    println!("§4.6 XOR 0x5c (outside): {} 5c 5c ...", spaced(&opad));
    let inner = hmac::inner(key, &[b"test-input"]);
    println!("§4.6 inner print: {}", hex(&inner));
    let t0 = hmac::hmac(key, b"test-input");
    println!("§4.6 HMAC('test-key', 'test-input'): {}", hex(&t0));
    let mut outer = Blake2s::new(32);
    outer.update(&k.map(|b| b ^ 0x5c));
    outer.update(&inner);
    assert_eq!(outer.finish(), t0.to_vec());

    // 4.7: the key stretcher, on wireguard-go's first test case.
    let (t1, t2, t3) = kdf::kdf3(key, b"test-input");
    println!("§4.7 τ1 = HMAC(τ0, 01):      {}", hex(&t1));
    println!("§4.7 τ2 = HMAC(τ0, τ1 ‖ 02): {}", hex(&t2));
    println!("§4.7 τ3 = HMAC(τ0, τ2 ‖ 03): {}", hex(&t3));

    // 4.8: the trap: the same recipe on keyed BLAKE2s.
    let w0 = blake2s::keyed(key, b"test-input", 32);
    let w1 = blake2s::keyed(&w0, &[1], 32);
    println!("§4.8 with keyed BLAKE2s, τ0: {}", hex(&w0));
    println!("§4.8 with keyed BLAKE2s, τ1: {}", hex(&w1));
    println!(
        "§4.8 the Go version's t0 is {}...: {}",
        &hex(&t1)[..8],
        if w1 == t1.to_vec() {
            "the same"
        } else {
            "not the same"
        }
    );

    // 4.9: one secret, two starts, two salts, four keys.
    let card = b"send revati-v3.pdf";
    for (start, salt) in [("start 1", SALT_A), ("start 2", SALT_B)] {
        let salt = unhex(salt);
        let (ira, raghav) = kdf::kdf2(&salt, &secret);
        println!("§4.9 {start}: salt {}", hex(&salt));
        println!("§4.9   Ira's key    {}", hex(&ira));
        println!("§4.9   Raghav's key {}", hex(&raghav));
        let sealed = aead::seal(&ira, &aead::counter_nonce(0), &[], card);
        println!("§4.9   counter 0 sealed: {}", spaced(&sealed[..18]));
    }
}
