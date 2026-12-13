//! Poly1305 (RFC 8439, section 2.5): a one-time key of 32 bytes, r and s,
//! turns any message into a 16-byte tag. The message, 16 bytes at a time,
//! becomes the coefficients of a polynomial, evaluated at the secret point
//! r on a clock of 2^130 - 5 hours; s is added at the end. A key seals one
//! message only.
//!
//! Numbers of 130 bits do not fit in a u128, so they are kept as five
//! 26-bit pieces (limbs) in u32s, and products in u64s, the way the
//! public-domain poly1305-donna does it (RFC 8439, section 3). Every
//! message of the same length takes the same steps: no branch depends on
//! the key or the message.
//!
//! Learning code: not audited, never for real secrets.

const MASK: u32 = (1 << 26) - 1;

/// A number below 2^130 in five 26-bit limbs, lowest first.
type Limbs = [u32; 5];

/// Five 26-bit limbs from 16 little-endian bytes, plus `top` (1 << 24 in
/// the last limb is 2^128: the "one bit beyond the block" of RFC 8439).
fn limbs(b: &[u8; 16], top: u32) -> Limbs {
    let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    [
        w(0) & MASK,
        (w(3) >> 2) & MASK,
        (w(6) >> 4) & MASK,
        (w(9) >> 6) & MASK,
        (w(12) >> 8) | top,
    ]
}

/// The tag of `msg` under the one-time key `key` (r, then s).
pub fn tag(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // Clamp r (RFC 8439, 2.5): clear the top 4 bits of bytes 3, 7, 11,
    // 15 and the bottom 2 bits of bytes 4, 8, 12.
    let mut rb: [u8; 16] = key[..16].try_into().expect("16 bytes");
    for i in [3, 7, 11, 15] {
        rb[i] &= 15;
    }
    for i in [4, 8, 12] {
        rb[i] &= 252;
    }
    let r = limbs(&rb, 0);
    let mut h: Limbs = [0; 5];
    for chunk in msg.chunks(16) {
        // A short last block gets its 0x01 right after its last byte.
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        let top = if chunk.len() == 16 {
            1 << 24
        } else {
            b[chunk.len()] = 1;
            0
        };
        let m = limbs(&b, top);
        for i in 0..5 {
            h[i] += m[i];
        }
        h = times_r(&h, &r);
    }
    finish(h, key[16..].try_into().expect("16 bytes"))
}

/// h × r on the clock of 2^130 - 5. A piece of the product that lands at
/// 2^130 or above wraps round to the bottom times 5, because 2^130 is 5
/// hours past the clock's 12 o'clock: that is what the `* 5` below does.
fn times_r(h: &Limbs, r: &Limbs) -> Limbs {
    let [h0, h1, h2, h3, h4] = h.map(u64::from);
    let [r0, r1, r2, r3, r4] = r.map(u64::from);
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
    let d = [
        h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1,
        h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2,
        h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3,
        h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4,
        h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0,
    ];
    // Carry each limb's spill-over into the next; the top one wraps.
    let mut out: Limbs = [0; 5];
    let mut carry = 0u64;
    for i in 0..5 {
        let v = d[i] + carry;
        out[i] = (v as u32) & MASK;
        carry = v >> 26;
    }
    let v = u64::from(out[0]) + carry * 5;
    out[0] = (v as u32) & MASK;
    out[1] += (v >> 26) as u32;
    out
}

/// Reduce h fully below 2^130 - 5, add s, keep the low 128 bits.
fn finish(mut h: Limbs, s: &[u8; 16]) -> [u8; 16] {
    let mut carry = 0;
    for _ in 0..2 {
        for limb in h.iter_mut() {
            *limb += carry;
            carry = *limb >> 26;
            *limb &= MASK;
        }
        h[0] += carry * 5;
        carry = 0;
    }
    // g = h + 5 - 2^130. If that does not go below zero, h was at least
    // 2^130 - 5 and g is the answer; pick it without a branch.
    let mut g: Limbs = [0; 5];
    let mut c = 5;
    for i in 0..5 {
        let v = h[i] + c;
        g[i] = v & MASK;
        c = v >> 26;
    }
    let use_g = 0u32.wrapping_sub(c); // all ones if g >= 0, else zero
    for i in 0..5 {
        h[i] = (h[i] & !use_g) | (g[i] & use_g);
    }
    // h as 128 bits (the bits past 2^128 are dropped), plus s.
    let lo = u128::from(h[0])
        | u128::from(h[1]) << 26
        | u128::from(h[2]) << 52
        | u128::from(h[3]) << 78
        | u128::from(h[4]) << 104;
    lo.wrapping_add(u128::from_le_bytes(*s)).to_le_bytes()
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

    // The chapter's small clock: 13 hours, the point r = 5, s = 9, the
    // message 3, 1, 4. The same steps as tag(), with tiny numbers.
    #[test]
    fn small_clock() {
        let (r, s) = (5, 9);
        let mut acc = 0;
        for m in [3, 1, 4] {
            acc = (acc + m) * r % 13;
        }
        assert_eq!(acc, 4);
        assert_eq!((acc + s) % 16, 13);
    }

    // RFC 8439, 2.5.2: "Cryptographic Forum Research Group".
    #[test]
    fn rfc8439_2_5_2() {
        let key: [u8; 32] =
            hex("85 d6 be 78 57 55 6d 33 7f 44 52 fe 42 d5 06 a8
             01 03 80 8a fb 0d b2 fd 4a bf f6 af 41 49 f5 1b")
            .try_into()
            .unwrap();
        let want = hex("a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9");
        let t = tag(&key, b"Cryptographic Forum Research Group");
        assert_eq!(t.to_vec(), want);
    }

    // One byte changed, a different tag.
    #[test]
    fn one_byte_changes_the_tag() {
        let key = [3u8; 32];
        let a = tag(&key, b"send revati-v3.pdf");
        let b = tag(&key, b"send revati-v1.pdf");
        assert_ne!(a, b);
    }
}
