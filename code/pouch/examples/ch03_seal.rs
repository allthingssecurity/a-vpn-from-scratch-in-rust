//! Chapter 3 on real bytes: a keystream alone hides but does not seal
//! (Manav turns v3 into v1), Raghav's fixed nonce lets Ekta read a card
//! she never saw, and the seal refuses Manav's change, and a changed label.
//!     cargo run -q --release --example ch03_seal
//! The key is a test key made for the book (32 bytes 0x50 ...), never for
//! anything real.

use pouch::{aead, chacha20};

fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn main() {
    let key: [u8; 32] = core::array::from_fn(|i| 0x50 + i as u8);
    let nonce = aead::counter_nonce(0);
    let ask = b"send revati-v3.pdf";

    // 1. ChaCha20 alone: hidden, but Manav can still change it.
    let mut card = ask.to_vec();
    chacha20::xor_keystream(&key, 1, &nonce, &mut card);
    println!("§3.2 Ira's card:      {}", String::from_utf8_lossy(ask));
    println!("§3.2 under ChaCha20:  {}", hex(&card));
    let flip = b'3' ^ b'1';
    card[13] ^= flip;
    println!(
        "§3.2 Manav XORs byte 13 with {flip:#04x} ('3' ^ '1'), not knowing \
         the key"
    );
    chacha20::xor_keystream(&key, 1, &nonce, &mut card);
    println!(
        "§3.2 Raghav's box reads: {}",
        String::from_utf8_lossy(&card)
    );

    // 2. Raghav's fixed nonce: two cards under one keystream.
    let second = b"make border 1.5 mm";
    let mut c1 = ask.to_vec();
    let mut c2 = second.to_vec();
    chacha20::xor_keystream(&key, 1, &nonce, &mut c1);
    chacha20::xor_keystream(&key, 1, &nonce, &mut c2);
    println!("§3.3 card 1 hidden: {}", hex(&c1));
    println!("§3.3 card 2 hidden: {}", hex(&c2));
    let x: Vec<u8> = c1.iter().zip(&c2).map(|(a, b)| a ^ b).collect();
    println!("§3.3 Ekta XORs them: {}", hex(&x));
    let guess: Vec<u8> = x.iter().zip(ask).map(|(a, b)| a ^ b).collect();
    println!(
        "§3.3 XOR with the card she guesses ({}): {}",
        String::from_utf8_lossy(ask),
        String::from_utf8_lossy(&guess)
    );

    // 3. The sealed pouch: the same change is refused.
    let mut sealed = aead::seal(&key, &nonce, &[], ask);
    println!(
        "§3.7 sealed: {} bytes = {} + {} (the tag {})",
        sealed.len(),
        ask.len(),
        aead::TAG_LEN,
        hex(&sealed[ask.len()..])
    );
    sealed[13] ^= flip;
    match aead::open(&key, &nonce, &[], &sealed) {
        Ok(p) => println!("§3.7 opened: {}", String::from_utf8_lossy(&p)),
        Err(e) => println!("§3.7 Manav's v1: refused: {e}"),
    }
    sealed[13] ^= flip;
    let opened = aead::open(&key, &nonce, &[], &sealed).expect("untouched");
    println!(
        "§3.7 untouched: opened: {}",
        String::from_utf8_lossy(&opened)
    );

    // 4. The label outside: readable by all, covered by the seal.
    let label = b"to: the press";
    let sealed = aead::seal(&key, &nonce, label, ask);
    let moved = b"to: the bank!";
    match aead::open(&key, &nonce, moved, &sealed) {
        Ok(_) => println!("§3.7 label changed: opened"),
        Err(e) => println!(
            "§3.7 label changed to '{}': refused: {e}",
            String::from_utf8_lossy(moved)
        ),
    }
}
