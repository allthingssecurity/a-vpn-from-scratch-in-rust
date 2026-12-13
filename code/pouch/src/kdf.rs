//! The protocol's key stretcher, Kdf1, Kdf2 and Kdf3 (the whitepaper,
//! 5.4): HKDF (RFC 5869) built from HMAC-BLAKE2s. Extract, then expand:
//!   t0 := Hmac(key, input)            one 32-byte secret from the inputs
//!   t1 := Hmac(t0, 0x1)               the first key
//!   ti := Hmac(t0, t(i-1) ‖ i)        each next key
//! The trap (research/facts.md, trap 3): it is HMAC-BLAKE2s, not keyed
//! BLAKE2s. Both take a key and give 32 bytes; only one matches the
//! kernel's WireGuard and wireguard-go.
//!
//! Learning code: not audited, never for real secrets.

use crate::hmac::hmac_parts;

pub const KEY_LEN: usize = 32;

/// Extract and expand: n keys of 32 bytes (n is 1, 2 or 3).
fn kdf<const N: usize>(key: &[u8], input: &[u8]) -> [[u8; KEY_LEN]; N] {
    let t0 = hmac_parts(key, &[input]);
    let mut out = [[0u8; KEY_LEN]; N];
    for i in 0..N {
        // t(i) = Hmac(t0, t(i-1) ‖ i); t1's message is the byte 1 alone.
        let prev: &[u8] = if i == 0 { &[] } else { &out[i - 1] };
        let next = hmac_parts(&t0, &[prev, &[i as u8 + 1]]);
        out[i] = next;
    }
    out
}

pub fn kdf1(key: &[u8], input: &[u8]) -> [u8; KEY_LEN] {
    let [t1] = kdf::<1>(key, input);
    t1
}

pub fn kdf2(key: &[u8], input: &[u8]) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let [t1, t2] = kdf::<2>(key, input);
    (t1, t2)
}

pub fn kdf3(
    key: &[u8],
    input: &[u8],
) -> ([u8; KEY_LEN], [u8; KEY_LEN], [u8; KEY_LEN]) {
    let [t1, t2, t3] = kdf::<3>(key, input);
    (t1, t2, t3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorter_is_a_prefix() {
        // Kdf1's key is Kdf2's first, and Kdf2's two are Kdf3's first two.
        let (a, b, _) = kdf3(b"salt", b"secret");
        assert_eq!(kdf2(b"salt", b"secret"), (a, b));
        assert_eq!(kdf1(b"salt", b"secret"), a);
    }
}
