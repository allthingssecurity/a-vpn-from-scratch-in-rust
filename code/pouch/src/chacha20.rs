//! ChaCha20 (RFC 8439, sections 2.1 to 2.4): a 32-byte key and a 12-byte
//! nonce make a long row of random-looking bytes, the keystream, which is
//! XORed onto the message. The same call seals and opens.
//!
//! Learning code: not audited, never for real secrets.

/// "expand 32-byte k" in four little-endian words (RFC 8439, 2.3): the
/// first row of every block, the same for everyone.
pub const CONSTANTS: [u32; 4] =
    [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// One quarter round on four of the sixteen words (RFC 8439, 2.1 and
/// 2.2): add, XOR, roll, four times. Only the indices are inputs, never
/// a secret, so every key takes the same steps in the same time.
pub fn quarter_round(
    s: &mut [u32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The starting state (RFC 8439, 2.3): 4 constant words, 8 key words,
/// the block counter, 3 nonce words. All read little-endian.
pub fn state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let word = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&CONSTANTS);
    for i in 0..8 {
        s[4 + i] = word(&key[4 * i..]);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = word(&nonce[4 * i..]);
    }
    s
}

/// The 20 rounds alone: ten times a column round, then a diagonal one.
pub fn rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(s, 0, 4, 8, 12); // the four columns
        quarter_round(s, 1, 5, 9, 13);
        quarter_round(s, 2, 6, 10, 14);
        quarter_round(s, 3, 7, 11, 15);
        quarter_round(s, 0, 5, 10, 15); // the four diagonals
        quarter_round(s, 1, 6, 11, 12);
        quarter_round(s, 2, 7, 8, 13);
        quarter_round(s, 3, 4, 9, 14);
    }
}

/// One 64-byte block of keystream (RFC 8439, 2.3): stir a copy of the
/// state 20 rounds, then add the starting state back in, word by word.
/// Without that last addition the rounds could be run backwards to the
/// key.
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let start = state(key, counter, nonce);
    let mut s = start;
    rounds(&mut s);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = s[i].wrapping_add(start[i]);
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// XOR the keystream onto `data`, block `counter`, `counter + 1`, ...
/// (RFC 8439, 2.4). Sealing and opening are the same call.
pub fn xor_keystream(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    for (j, chunk) in data.chunks_mut(64).enumerate() {
        let ks = block(key, counter.wrapping_add(j as u32), nonce);
        for (byte, k) in chunk.iter_mut().zip(ks) {
            *byte ^= k;
        }
    }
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

    #[test]
    fn constants_spell_expand_32_byte_k() {
        let mut b = Vec::new();
        for w in CONSTANTS {
            b.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(b, b"expand 32-byte k");
    }

    // The chapter's first line by hand, on small numbers: a += b; d ^= a;
    // d <<<= 16 with a = 1, b = 2, d = 4 gives a = 3, d = 7 << 16.
    #[test]
    fn first_line_on_small_numbers() {
        let mut a: u32 = 1;
        let b: u32 = 2;
        let mut d: u32 = 4;
        a = a.wrapping_add(b);
        d = (d ^ a).rotate_left(16);
        assert_eq!((a, d), (3, 0x0007_0000));
    }

    // RFC 8439, 2.1.1: the quarter round on four numbers.
    #[test]
    fn rfc8439_2_1_1_quarter_round() {
        let mut s = [0u32; 16];
        s[..4].copy_from_slice(&[
            0x1111_1111,
            0x0102_0304,
            0x9b8d_6f43,
            0x0123_4567,
        ]);
        quarter_round(&mut s, 0, 1, 2, 3);
        assert_eq!(
            s[..4],
            [0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb]
        );
    }

    // RFC 8439, 2.3.2: the state, the state after 20 rounds, and the block.
    #[test]
    fn rfc8439_2_3_2_block() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] =
            hex("000000090000004a00000000").try_into().unwrap();
        let s = state(&key, 1, &nonce);
        assert_eq!(
            s[12..],
            [0x0000_0001, 0x0900_0000, 0x4a00_0000, 0x0000_0000]
        );
        let mut r = s;
        rounds(&mut r);
        assert_eq!(
            r[..4],
            [0x8377_78ab, 0xe238_d763, 0xa67a_e21e, 0x5950_bb2f]
        );
        let want = hex("10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4
             c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e
             d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2
             b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e");
        assert_eq!(block(&key, 1, &nonce).to_vec(), want);
    }

    #[test]
    fn sealing_twice_opens() {
        let key = [7u8; 32];
        let nonce = [1u8; 12];
        let mut m = b"send revati-v3.pdf".to_vec();
        xor_keystream(&key, 1, &nonce, &mut m);
        assert_ne!(m, b"send revati-v3.pdf");
        xor_keystream(&key, 1, &nonce, &mut m);
        assert_eq!(m, b"send revati-v3.pdf");
    }
}
