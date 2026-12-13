//! HMAC (RFC 2104) over BLAKE2s: the standard recipe that turns a plain
//! fingerprint machine into a keyed one. Hash twice, with the key mixed in
//! each time, once XORed with 0x36 bytes (inside) and once with 0x5c bytes
//! (outside). The protocol's Hmac (the whitepaper, 5.4: "the ordinary
//! BLAKE2s hash function used in an HMAC construction").
//!
//! Learning code: not audited, never for real secrets.

use crate::blake2s::{self, BLOCK_LEN, Blake2s, HASH_LEN};

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// The key as one 64-byte block (BLAKE2s's block size, RFC 2104's "B"):
/// a longer key is first hashed to 32 bytes; then zeros fill the block.
pub fn key_block(key: &[u8]) -> [u8; BLOCK_LEN] {
    let mut k = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        k[..HASH_LEN].copy_from_slice(&blake2s::hash(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    k
}

/// The inner fingerprint: Hash((K ^ ipad) ‖ message).
pub fn inner(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let k = key_block(key);
    let mut h = Blake2s::new(HASH_LEN);
    h.update(&k.map(|b| b ^ IPAD));
    for p in parts {
        h.update(p);
    }
    h.finish().try_into().expect("32 bytes")
}

/// HMAC-BLAKE2s of the parts, one after another (no separators):
/// Hash((K ^ opad) ‖ Hash((K ^ ipad) ‖ message)).
pub fn hmac_parts(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let k = key_block(key);
    let mut h = Blake2s::new(HASH_LEN);
    h.update(&k.map(|b| b ^ OPAD));
    h.update(&inner(key, parts));
    h.finish().try_into().expect("32 bytes")
}

/// HMAC-BLAKE2s of one message, 32 bytes out.
pub fn hmac(key: &[u8], msg: &[u8]) -> [u8; HASH_LEN] {
    hmac_parts(key, &[msg])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_by_hand() {
        // 't' is 0x74: 0x74 ^ 0x36 = 0x42 ('B'), 0x74 ^ 0x5c = 0x28 ('(').
        let k = key_block(b"test-key");
        assert_eq!(k[0] ^ IPAD, 0x42);
        assert_eq!(k[0] ^ OPAD, 0x28);
        assert_eq!(k[8] ^ IPAD, 0x36); // the zeros that fill the block
    }

    #[test]
    fn parts_are_one_message() {
        assert_eq!(hmac_parts(b"k", &[b"ab", b"c"]), hmac(b"k", b"abc"));
    }

    #[test]
    fn long_key_is_hashed_first() {
        let long = [9u8; 100];
        assert_eq!(hmac(&long, b"x"), hmac(&blake2s::hash(&long), b"x"));
    }
}
