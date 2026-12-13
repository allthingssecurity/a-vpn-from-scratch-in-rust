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
/// both lengths as 8 little-endian bytes. Chapter 10: fed to Poly1305
/// piece by piece, where chapter 3 copied all of it into one new buffer.
fn tag_of(otk: &[u8; 32], aad: &[u8], sealed: &[u8]) -> [u8; 16] {
    let mut p = poly1305::Poly1305::new(otk);
    p.update_padded(aad);
    p.update_padded(sealed);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(sealed.len() as u64).to_le_bytes());
    p.update_padded(&lengths);
    p.finish()
}

/// Chapter 10: seal `buf` where it lies (it comes back hidden) and
/// return the 16-byte tag. No new buffer.
pub fn seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    chacha20::xor_keystream(key, 1, nonce, buf); // block 0 made otk
    tag_of(&poly_key(key, nonce), aad, buf)
}

/// Chapter 10: open `buf`, the sealed bytes followed by their tag, where
/// it lies. Only if the tag fits is the keystream undone; then the first
/// `buf.len() - 16` bytes are the contents, and their length is returned.
pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<usize, String> {
    if buf.len() < TAG_LEN {
        return Err(format!(
            "{} bytes is too short to hold a {TAG_LEN}-byte seal",
            buf.len()
        ));
    }
    let n = buf.len() - TAG_LEN;
    let (sealed, tag) = buf.split_at_mut(n);
    if !same(&tag_of(&poly_key(key, nonce), aad, sealed), tag) {
        return Err("the seal does not fit: changed on the way, or \
                    sealed with another key or nonce"
            .into());
    }
    chacha20::xor_keystream(key, 1, nonce, sealed);
    Ok(n)
}

/// Seal `plain`: the hidden bytes (as long as `plain`), then the tag.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Vec<u8> {
    let mut out = plain.to_vec();
    let tag = seal_in_place(key, nonce, aad, &mut out);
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
    let mut buf = pouch.to_vec();
    let n = open_in_place(key, nonce, aad, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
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

    /// RFC 8439, A.5: the 265 sealed bytes.
    const A5_SEALED: &str = "64 a0 86 15 75 86 1a f4 60 f0 62 c7 9b e6 43 bd
         5e 80 5c fd 34 5c f3 89 f1 08 67 0a c7 6c 8c b2
         4c 6c fc 18 75 5d 43 ee a0 9e e9 4e 38 2d 26 b0
         bd b7 b7 3c 32 1b 01 00 d4 f0 3b 7f 35 58 94 cf
         33 2f 83 0e 71 0b 97 ce 98 c8 a8 4a bd 0b 94 81
         14 ad 17 6e 00 8d 33 bd 60 f9 82 b1 ff 37 c8 55
         97 97 a0 6e f4 f0 ef 61 c1 86 32 4e 2b 35 06 38
         36 06 90 7b 6a 7c 02 b0 f9 f6 15 7b 53 c8 67 e4
         b9 16 6c 76 7b 80 4d 46 a5 9b 52 16 cd e7 a4 e9
         90 40 c5 a4 04 33 22 5e e2 82 a1 b0 a0 6c 52 3e
         af 45 34 d7 f8 3f a1 15 5b 00 47 71 8c bc 54 6a
         0d 07 2b 04 b3 56 4e ea 1b 42 22 73 f5 48 27 1a
         0b b2 31 60 53 fa 76 99 19 55 eb d6 31 59 43 4e
         ce bb 4e 46 6d ae 5a 10 73 a6 72 76 27 09 7a 10
         49 e6 17 d9 1d 36 10 94 fa 68 f0 ff 77 98 71 30
         30 5b ea ba 2e da 04 df 99 7b 71 4d 6c 6f 2c 29
         a6 ad 5c b4 02 2b 02 70 9b";

    // RFC 8439, A.5: opening a 265-byte AEAD message (key, nonce, AAD,
    // ciphertext and tag as printed there), in place.
    #[test]
    fn rfc8439_a_5_open() {
        let key: [u8; 32] =
            hex("1c 92 40 a5 eb 55 d3 8a f3 33 88 86 04 f6 b5 f0
             47 39 17 c1 40 2b 80 09 9d ca 5c bc 20 70 75 c0")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = hex("00 00 00 00 01 02 03 04 05 06 07 08")
            .try_into()
            .unwrap();
        let aad = hex("f3 33 88 86 00 00 00 00 00 00 4e 91");
        let mut buf = hex(A5_SEALED);
        buf.extend(hex("ee ad 9d 67 89 0c bb 22 39 23 36 fe a1 85 1f 38"));
        let n = open_in_place(&key, &nonce, &aad, &mut buf).unwrap();
        assert_eq!(n, 265);
        assert!(buf[..n].starts_with(b"Internet-Drafts are draft documents"));
        assert!(buf[..n].ends_with("in progress./\u{201d}".as_bytes()));
        // and sealing it again gives the RFC's bytes and tag back
        let tag = seal_in_place(&key, &nonce, &aad, &mut buf[..n]);
        assert_eq!(buf[..n], hex(A5_SEALED)[..]);
        assert_eq!(tag[..4], [0xee, 0xad, 0x9d, 0x67]);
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
