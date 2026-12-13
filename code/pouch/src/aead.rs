//! ChaCha20-Poly1305 (RFC 8439, section 2.8): the sealed pouch. ChaCha20
//! hides the contents; Poly1305 puts a 16-byte seal over the hidden bytes
//! and over the "associated data", an outside label that stays readable
//! but cannot be changed without breaking the seal.
//!
//! Learning code: not audited, never for real secrets.

use crate::{chacha20, poly1305};

/// The seal: 16 bytes after the sealed contents.
pub const TAG_LEN: usize = 16;

/// The protocol's nonce for counter n: 4 zero bytes, then n as 8
/// little-endian bytes (the whitepaper, 5.4: "32 bits of zeros followed by
/// the 64-bit little-endian value of counter").
pub fn counter_nonce(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    nonce
}

/// Poly1305's one-time key (RFC 8439, 2.6): the first 32 bytes of
/// ChaCha20's block 0 for this key and nonce. A new nonce, a new key.
pub fn poly_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let b = chacha20::block(key, 0, nonce);
    b[..32].try_into().expect("32 bytes")
}

/// What Poly1305 reads (RFC 8439, 2.8): the associated data and the
/// sealed contents, each padded with zeros to a multiple of 16, then
/// both lengths as 8 little-endian bytes.
fn tag_of(otk: &[u8; 32], aad: &[u8], sealed: &[u8]) -> [u8; 16] {
    let pad = |n: usize| vec![0u8; (16 - n % 16) % 16];
    let mut m = Vec::with_capacity(aad.len() + sealed.len() + 46);
    m.extend_from_slice(aad);
    m.extend(pad(aad.len()));
    m.extend_from_slice(sealed);
    m.extend(pad(sealed.len()));
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(sealed.len() as u64).to_le_bytes());
    poly1305::tag(otk, &m)
}

/// Seal `plain`: the hidden bytes (as long as `plain`), then the tag.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Vec<u8> {
    let mut out = plain.to_vec();
    chacha20::xor_keystream(key, 1, nonce, &mut out); // block 0 made otk
    let tag = tag_of(&poly_key(key, nonce), aad, &out);
    out.extend_from_slice(&tag);
    out
}

/// Open a sealed pouch: check the tag first, and only if it fits, undo
/// the keystream. A pouch that does not fit is refused whole.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    pouch: &[u8],
) -> Result<Vec<u8>, String> {
    if pouch.len() < TAG_LEN {
        return Err(format!(
            "{} bytes is too short to hold a {TAG_LEN}-byte seal",
            pouch.len()
        ));
    }
    let (sealed, tag) = pouch.split_at(pouch.len() - TAG_LEN);
    let want = tag_of(&poly_key(key, nonce), aad, sealed);
    if !same(&want, tag) {
        return Err("the seal does not fit: changed on the way, or \
                    sealed with another key or nonce"
            .into());
    }
    let mut plain = sealed.to_vec();
    chacha20::xor_keystream(key, 1, nonce, &mut plain);
    Ok(plain)
}

/// Compare two tags in constant time: look at every byte, whatever the
/// first difference, so the time taken says nothing about where it is
/// (RFC 8439, section 4: "MUST use a constant-time comparison").
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false; // lengths are public: 16 and 16
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // black_box keeps the compiler from adding an early exit.
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: \
        If I could offer you only one tip for the future, sunscreen would \
        be it.";

    // RFC 8439, 2.8.2. Its nonce is 07 00 00 00 then the 8-byte IV: the
    // RFC's own layout, not the protocol's (counter_nonce).
    #[test]
    fn rfc8439_2_8_2() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; 12] =
            hex("07000000 4041424344454647").try_into().unwrap();
        let aad = hex("50515253 c0c1c2c3 c4c5c6c7");
        let out = seal(&key, &nonce, &aad, SUNSCREEN);
        assert_eq!(out.len(), 114 + 16);
        assert_eq!(out[..8], hex("d3 1a 8d 34 64 8e 60 db")[..]);
        let tag = hex("1a e1 0b 59 4f 09 e2 6a 7e 90 2e cb d0 60 06 91");
        assert_eq!(out[114..], tag[..]);
        assert_eq!(open(&key, &nonce, &aad, &out).unwrap(), SUNSCREEN);
    }

    #[test]
    fn a_changed_byte_is_refused() {
        let key = [9u8; 32];
        let nonce = counter_nonce(0);
        let mut out = seal(&key, &nonce, b"", b"send revati-v3.pdf");
        out[13] ^= b'3' ^ b'1'; // Manav's v3 -> v1
        assert!(open(&key, &nonce, b"", &out).is_err());
    }

    #[test]
    fn a_changed_label_is_refused() {
        let key = [9u8; 32];
        let nonce = counter_nonce(5);
        let out = seal(&key, &nonce, b"to: press", b"proof");
        assert!(open(&key, &nonce, b"to: Press", &out).is_err());
        assert!(open(&key, &counter_nonce(6), b"to: press", &out).is_err());
        assert_eq!(open(&key, &nonce, b"to: press", &out).unwrap(), b"proof");
    }

    #[test]
    fn counter_nonce_layout() {
        assert_eq!(counter_nonce(1).to_vec(), hex("00000000 0100000000000000"));
        assert_eq!(
            counter_nonce(0x0102_0304).to_vec(),
            hex("00000000 0403020100000000")
        );
    }

    #[test]
    fn same_compares_every_byte() {
        assert!(same(&[1, 2, 3], &[1, 2, 3]));
        assert!(!same(&[1, 2, 3], &[1, 2, 4]));
        assert!(!same(&[0, 2, 3], &[1, 2, 3]));
        assert!(!same(&[1, 2], &[1, 2, 3]));
    }
}
