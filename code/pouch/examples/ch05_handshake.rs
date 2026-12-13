//! Chapter 5's handshake in one process, one labelled line per step:
//! X25519 on RFC 7748's keys, the book's test keys, the chain of ck and h,
//! the 148-byte and 92-byte letters field by field, the two keys at the
//! end, and Raghav's quick fix of keeping one ephemeral key.
//!     cargo run -q --release --example ch05_handshake
//! Everything is fixed: the static keys are TEST KEYS (pouch genkey with
//! POUCH_SEED=20261213), the ephemerals and indices come from the seeded
//! source (seed 20261213 for Ira, 20261214 for Raghav), and the clock is
//! FIXED_NOW, 2026-12-13 00:00:00 UTC (code/lab/env.sh). byhand.py
//! recomputes every line in Python.

use pouch::keys::{Random, base64, test_key};
use pouch::messages::{self, INITIATION, RESPONSE};
use pouch::noise::{Initiator, KeyPair, Responder};
use pouch::{blake2s, x25519};

const SEED: u64 = 20261213;
const NOW: u64 = 1797120000;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

/// A letter's fields, one line each, from messages::fields.
fn show(section: &str, msg: &[u8]) {
    let mut at = 0;
    for (name, len) in messages::fields(msg[0]) {
        let b = &msg[at..at + len];
        println!("{section}   {at:3} {name} ({len}): {}", hex(b));
        at += len;
    }
}

fn main() {
    // 5.3: RFC 7748 6.1, Alice and Bob.
    let a = unhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    );
    let b = unhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    );
    let (pa, pb) = (x25519::public_key(&a), x25519::public_key(&b));
    println!("§5.3 Alice's public key: {}", hex(&pa));
    println!("§5.3 Bob's public key:   {}", hex(&pb));
    let ka = x25519::shared_secret(&a, &pb).unwrap();
    let kb = x25519::shared_secret(&b, &pa).unwrap();
    println!("§5.3 Alice's secret:     {}", hex(&ka));
    println!("§5.3 Bob's secret:       {}", hex(&kb));
    println!("§5.3 the same: {}", if ka == kb { "yes" } else { "no" });
    let c = x25519::clamp(a);
    println!(
        "§5.3 clamping Alice's key: first byte {:#04x} -> {:#04x}, last byte \
         {:#04x} -> {:#04x}",
        a[0], c[0], a[31], c[31]
    );

    // 5.4: the book's test keys.
    let seed = SEED.to_string();
    let si = KeyPair::from_private(test_key("ira", &seed));
    let sr = KeyPair::from_private(test_key("raghav", &seed));
    println!("§5.4 Ira's private key (TEST):    {}", base64(&si.private));
    println!("§5.4 Ira's public key:            {}", base64(&si.public));
    println!("§5.4 Raghav's private key (TEST): {}", base64(&sr.private));
    println!("§5.4 Raghav's public key:         {}", base64(&sr.public));

    // The ephemerals and indices, as pouch handshake draws them.
    let (mut ri, mut rr) = (Random::Seeded(SEED), Random::Seeded(SEED + 1));
    let (idx_i, ei) = (ri.index(), KeyPair::from_private(ri.key()));
    let (idx_r, er) = (rr.index(), KeyPair::from_private(rr.key()));
    println!("§5.6 Ira's ephemeral public key:    {}", hex(&ei.public));
    println!("§5.6 Raghav's ephemeral public key: {}", hex(&er.public));

    // 5.8: letter 1.
    let clock = messages::timestamp(NOW, 0);
    let (m1, mut ira) =
        messages::initiation(&si, &sr.public, ei.clone(), idx_i, clock)
            .unwrap();
    println!("§5.8 the clock reading: {}", hex(&clock));
    println!(
        "§5.8 mac1's key, Hash(\"mac1----\" ‖ Raghav's public key): {}",
        hex(&messages::mac1_key(&sr.public))
    );
    println!("§5.8 letter 1, {} bytes, type {INITIATION}:", m1.len());
    show("§5.8", &m1);
    let mut hello = messages::read_initiation(&sr, &m1).unwrap();
    println!(
        "§5.8 Raghav opened: Ira's static key {}, clock {}",
        if hello.initiator == si.public {
            "matches"
        } else {
            "differs"
        },
        hex(&hello.timestamp)
    );

    // 5.9: letter 2 and the two keys.
    let (m2, rs) = messages::response(&mut hello, &er, idx_r).unwrap();
    println!("§5.9 letter 2, {} bytes, type {RESPONSE}:", m2.len());
    show("§5.9", &m2);
    let is = messages::read_response(&mut ira, &si, idx_i, &m2).unwrap();
    println!("§5.9 Ira's send key:       {}", hex(&is.send));
    println!("§5.9 Raghav's receive key: {}", hex(&rs.receive));
    println!("§5.9 Raghav's send key:    {}", hex(&rs.send));
    println!("§5.9 Ira's receive key:    {}", hex(&is.receive));
    let same = is.send == rs.receive && is.receive == rs.send;
    println!("§5.9 both sides agree: {}", if same { "yes" } else { "no" });

    // 5.6: the chain, step by step, on Ira's side (first 4 bytes each).
    for (what, ck, h) in &ira.chain.steps {
        println!("§5.6 {:<46} ck {}  h {}", what, hex(&ck[..4]), hex(&h[..4]));
    }
    println!(
        "§5.6 Hash(construction) in full: {}",
        hex(&blake2s::hash(pouch::noise::CONSTRUCTION))
    );

    // 5.14: Raghav's quick fix, one ephemeral key kept in a file. A year
    // later the laptop is stolen: the thief has Ira's static key, the
    // kept ephemeral, and Ekta's copies of both letters.
    let mut thief =
        Initiator::new(messages::IDENTIFIER, si.clone(), sr.public, ei);
    let mut again = thief.write_first(&clock).unwrap();
    again.truncate(108);
    let replayed = again == m1[8..116];
    let opened = thief.read_second(&m2[12..60], &[0; 32]).is_ok();
    let (k1, _) = thief.chain.split();
    println!(
        "§5.14 with the kept ephemeral: letter 1 rebuilt {}, letter 2 opens \
         {}, Ira's send key recomputed {}",
        yes(replayed),
        yes(opened),
        yes(k1 == is.send)
    );
    // With a fresh ephemeral, thrown away after the handshake, the thief
    // holds both static keys and still lacks one private key for ee.
    let guess = KeyPair::from_private([7; 32]);
    let mut t2 =
        Initiator::new(messages::IDENTIFIER, si.clone(), sr.public, guess);
    t2.write_first(&clock).unwrap();
    let opened = t2.read_second(&m2[12..60], &[0; 32]).is_ok();
    let mut t3 = Responder::new(messages::IDENTIFIER, sr.clone());
    let (who, said) = t3.read_first(&m1[8..116]).unwrap();
    println!(
        "§5.14 without it: letter 2 opens {}; with Raghav's static key the \
         thief reads letter 1's sender {} and clock {}",
        yes(opened),
        if who == si.public { "Ira" } else { "unknown" },
        hex(&said)
    );
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}
