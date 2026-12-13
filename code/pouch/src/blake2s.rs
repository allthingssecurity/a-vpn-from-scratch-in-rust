//! BLAKE2s (RFC 7693): the fingerprint machine. Any number of bytes in,
//! 1 to 32 bytes out (32 for the protocol's Hash), and, with a key of up to
//! 32 bytes, a keyed fingerprint (16 bytes for the protocol's Mac).
//!
//! The state is eight 32-bit words. Each 64-byte block of input is stirred
//! into it by the compression function F, ten rounds of G, which is
//! ChaCha20's quarter round with two words of the block added in.
//!
//! Learning code: not audited, never for real secrets.

/// Bytes in one block: the input is cut into blocks of 64.
pub const BLOCK_LEN: usize = 64;

/// The protocol's Hash and Mac sizes (the whitepaper, 5.4).
pub const HASH_LEN: usize = 32;
pub const MAC_LEN: usize = 16;

/// RFC 7693, 2.6: the first 32 bits of the fractional parts of the square
/// roots of the first eight primes (the same words as SHA-256's start).
pub const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// RFC 7693, 2.7: which block words each round feeds to G, in order.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// RFC 7693, 3.1: ChaCha20's quarter round, rolled right instead of left,
/// with block word x added in the first line and y in the fifth.
pub fn g(
    v: &mut [u32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    x: u32,
    y: u32,
) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// The work vector F starts from (RFC 7693, 3.2): the state, then the IV
/// with the byte count t in words 12 and 13, and word 14 flipped on the
/// last block.
pub fn start_vector(h: &[u32; 8], t: u64, last: bool) -> [u32; 16] {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    v
}

/// One round: G on the four columns, then on the four diagonals.
pub fn round(v: &mut [u32; 16], m: &[u32; 16], i: usize) {
    let s = &SIGMA[i % 10];
    g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
}

/// The block's 64 bytes as 16 words, lowest byte first.
pub fn words(block: &[u8; BLOCK_LEN]) -> [u32; 16] {
    core::array::from_fn(|i| {
        u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().expect("4"))
    })
}

/// The compression function F (RFC 7693, 3.2): stir one block into the
/// state h. `t` counts every byte fed in so far, this block included;
/// `last` is the final-block flag.
pub fn compress(h: &mut [u32; 8], block: &[u8; BLOCK_LEN], t: u64, last: bool) {
    let m = words(block);
    let mut v = start_vector(h, t, last);
    for i in 0..10 {
        round(&mut v, &m, i);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// A BLAKE2s computation in progress: feed it bytes with `update`, then
/// `finish`. The last block waits in `buf` until `finish`, because only
/// then do we know it is the last one.
#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    t: u64,
    out_len: usize,
}

impl Blake2s {
    /// An unkeyed fingerprint of `out_len` bytes (1 to 32).
    pub fn new(out_len: usize) -> Blake2s {
        Blake2s::with_key(&[], out_len)
    }

    /// A keyed fingerprint (RFC 7693, 3.3): the key, padded with zeros to
    /// a whole block, goes in first. Key 0 to 32 bytes, output 1 to 32.
    pub fn with_key(key: &[u8], out_len: usize) -> Blake2s {
        assert!((1..=HASH_LEN).contains(&out_len), "BLAKE2s: 1 to 32 out");
        assert!(key.len() <= 32, "BLAKE2s: a key of at most 32 bytes");
        let mut h = IV;
        // The parameter block's first word, 0x0101kknn (RFC 7693, 2.5).
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ out_len as u32;
        let mut s = Blake2s {
            h,
            buf: [0; BLOCK_LEN],
            buf_len: 0,
            t: 0,
            out_len,
        };
        if !key.is_empty() {
            s.buf[..key.len()].copy_from_slice(key);
            s.buf_len = BLOCK_LEN;
        }
        s
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == BLOCK_LEN {
                // A full block and more to come: not the last one.
                self.t += BLOCK_LEN as u64;
                compress(&mut self.h, &self.buf, self.t, false);
                self.buf_len = 0;
            }
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    /// The last block, padded with zeros, with the final flag set.
    pub fn finish(mut self) -> Vec<u8> {
        self.t += self.buf_len as u64;
        self.buf[self.buf_len..].fill(0);
        compress(&mut self.h, &self.buf, self.t, true);
        let mut out = Vec::with_capacity(HASH_LEN);
        for w in self.h {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.truncate(self.out_len);
        out
    }
}

/// The protocol's Hash: BLAKE2s with 32 bytes out.
pub fn hash(data: &[u8]) -> [u8; HASH_LEN] {
    let mut s = Blake2s::new(HASH_LEN);
    s.update(data);
    s.finish().try_into().expect("32 bytes")
}

/// Keyed BLAKE2s with `out_len` bytes out.
pub fn keyed(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    let mut s = Blake2s::with_key(key, out_len);
    s.update(data);
    s.finish()
}

/// The protocol's Mac: keyed BLAKE2s with 16 bytes out (the whitepaper,
/// 5.4: "Keyed-Blake2s(key, input, 16)").
pub fn mac(key: &[u8], data: &[u8]) -> [u8; MAC_LEN] {
    keyed(key, data, MAC_LEN).try_into().expect("16 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_word() {
        // Unkeyed, 32 bytes out: 0x01010020. Key 32, 16 out: 0x01012010.
        let h = Blake2s::new(32).h;
        assert_eq!(h[0], 0x6a09_e667 ^ 0x0101_0020);
        assert_eq!(h[0], 0x6b08_e647);
        let k = Blake2s::with_key(&[7; 32], 16).h;
        assert_eq!(k[0], 0x6a09_e667 ^ 0x0101_2010);
    }

    #[test]
    fn same_in_pieces() {
        // Fed in one piece or many, the same print (blocks wait for more).
        let data: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
        for cut in [0, 1, 63, 64, 65, 128, 199, 200] {
            let mut s = Blake2s::new(32);
            s.update(&data[..cut]);
            s.update(&data[cut..]);
            assert_eq!(s.finish(), hash(&data).to_vec(), "cut {cut}");
        }
    }

    #[test]
    fn one_letter_changes_the_print() {
        let a = hash(b"send revati-v3.pdf");
        let b = hash(b"send revati-v1.pdf");
        let differ: u32 =
            a.iter().zip(&b).map(|(x, y)| (x ^ y).count_ones()).sum();
        assert!(differ > 64, "{differ} bits differ");
    }
}
