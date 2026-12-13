//! Chapter 8: XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), the seal
//! of the cookie reply. Chapter 3's ChaCha20-Poly1305 with a 24-byte
//! nonce instead of 12: HChaCha20 turns the key and the first 16 bytes of
//! the nonce into a new key, and that key seals with chapter 3's code,
//! under the protocol's third 12-byte nonce: 4 zero bytes, then the last
//! 8 of the 24. A 24-byte nonce is long enough to pick at random.
//!
//! Learning code: not audited, never for real secrets.

use crate::{aead, chacha20};

pub const NONCE_LEN: usize = 24;

/// HChaCha20 (the draft's 2.2): ChaCha20's starting state with the 16
/// nonce bytes in the last row (no block counter), the same 20 rounds,
/// then the first and last rows as a new 32-byte key. Unlike a ChaCha20
/// block, the starting state is not added back.
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let first = u32::from_le_bytes(nonce[..4].try_into().expect("4"));
    let rest: [u8; 12] = nonce[4..].try_into().expect("12 bytes");
    let mut s = chacha20::state(key, first, &rest);
    chacha20::rounds(&mut s);
    let mut out = [0u8; 32];
    for (i, w) in s[..4].iter().chain(&s[12..]).enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// The draft's 2.3: the new key from HChaCha20, and the 12-byte nonce
/// for chapter 3's ChaCha20: 4 zero bytes, then nonce bytes 16 to 23.
pub fn subkey_and_nonce(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> ([u8; 32], [u8; 12]) {
    let sub = hchacha20(key, nonce[..16].try_into().expect("16 bytes"));
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce[16..]);
    (sub, n)
}

/// Seal `plain` under `key` with a 24-byte nonce: chapter 3's seal under
/// the subkey. Out come the hidden bytes, then the 16-byte tag.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
) -> Vec<u8> {
    let (sub, n) = subkey_and_nonce(key, nonce);
    aead::seal(&sub, &n, aad, plain)
}

/// Open what `seal` made; a tag that does not fit is refused whole.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, String> {
    let (sub, n) = subkey_and_nonce(key, nonce);
    aead::open(&sub, &n, aad, sealed)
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

    fn key_00_1f() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    // draft-irtf-cfrg-xchacha-03, 2.2.1: key 00..1f, the nonce below.
    #[test]
    fn draft_2_2_1_hchacha20() {
        let nonce: [u8; 16] =
            hex("000000090000004a0000000031415927").try_into().unwrap();
        let want = hex("82413b42 27b27bfe d30e4250 8a877d73
                        a0f9e4d5 8a74a853 c12ec413 26d3ecdc");
        assert_eq!(hchacha20(&key_00_1f(), &nonce).to_vec(), want);
    }

    // draft-irtf-cfrg-xchacha-03, A.3.1: RFC 8439's sunscreen text, AAD
    // and key, with a 24-byte IV; ciphertext and tag copied byte for byte.
    #[test]
    fn draft_a_3_1_aead() {
        let plain = b"Ladies and Gentlemen of the class of '99: If I could \
offer you only one tip for the future, sunscreen would be it.";
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let iv: [u8; 24] =
            hex("404142434445464748494a4b4c4d4e4f5051525354555657")
                .try_into()
                .unwrap();
        let (sub, n) = subkey_and_nonce(&key, &iv);
        assert_eq!(
            aead::poly_key(&sub, &n).to_vec(),
            hex("7b191f80f361f099094f6f4b8fb97df8\
                 47cc6873a8f2b190dd73807183f907d5")
        );
        let mut want = hex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
             21f9664c97637da9768812f615c68b13b52e",
        );
        want.extend(hex("c0875924c1c7987947deafd8780acf49"));
        let sealed = seal(&key, &iv, &aad, plain);
        assert_eq!(sealed, want);
        assert_eq!(open(&key, &iv, &aad, &sealed).unwrap(), plain);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(open(&key, &iv, &aad, &bad).is_err());
    }

    // draft-irtf-cfrg-xchacha-03, A.3.2.1: XChaCha20 alone, block counter
    // 0, all 304 bytes of its keystream and its ciphertext. Its IV ends
    // ...5556 58, not ...5657: copied as printed.
    #[test]
    fn draft_a_3_2_1_keystream() {
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let iv: [u8; 24] =
            hex("404142434445464748494a4b4c4d4e4f5051525354555658")
                .try_into()
                .unwrap();
        let (sub, n) = subkey_and_nonce(&key, &iv);
        let mut ks = vec![0u8; 304];
        chacha20::xor_keystream(&sub, 0, &n, &mut ks);
        let want_ks = hex(
            "1131ce9a2a20ae0d67c8935c7789fa1025c9e5bb720fb96f11354fb97af0bd9a
             adec0863ba60cac8582c48f86cdfc48edd46a48642c5de62ccf11c7b21bf337d
             29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4
             cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25
             5e766a5266b878846120ea64ad99aa479471e63befcbd37cd1c22a221fe46221
             5cf32c74895bf505863ccddd48f62916dc6521f1ec50a5ae08903aa259d9bf60
             7cd8026fba548604f1b6072d91bc91243a5b845f7fd171b02edc5a0a84cf28dd
             241146bc376e3f48df5e7fee1d11048c190a3d3deb0feb64b42d9c6fdeee290f
             a0e6ae2c26c0249ea8c181f7e2ffd100cbe5fd3c4f8271d62b15330cb8fdcf00
             b3df507ca8c924f7017b7e712d15a2eb",
        );
        assert_eq!(ks, want_ks);
        let mut text = b"The dhole (pronounced \"dole\") is also known as \
the Asiatic wild dog, red dog, and whistling dog. It is about the size of a \
German shepherd but looks more like a long-legged fox. This highly elusive \
and skilled jumper is classified with wolves, coyotes, jackals, and foxes \
in the taxonomic family Canidae."
            .to_vec();
        chacha20::xor_keystream(&sub, 0, &n, &mut text);
        let want_ct = hex(
            "4559abba4e48c16102e8bb2c05e6947f50a786de162f9b0b7e592a9b53d0d4e9
             8d8d6410d540a1a6375b26d80dace4fab52384c731acbf16a5923c0c48d3575d
             4d0d2c673b666faa731061277701093a6bf7a158a8864292a41c48e3a9b4c0da
             ece0f8d98d0d7e05b37a307bbb66333164ec9e1b24ea0d6c3ffddcec4f68e744
             3056193a03c810e11344ca06d8ed8a2bfb1e8d48cfa6bc0eb4e2464b74814240
             7c9f431aee769960e15ba8b96890466ef2457599852385c661f752ce20f9da0c
             09ab6b19df74e76a95967446f8d0fd415e7bee2a12a114c20eb5292ae7a349ae
             577820d5520a1f3fb62a17ce6a7e68fa7c79111d8860920bc048ef43fe84486c
             cb87c25f0ae045f0cce1e7989a9aa220a28bdd4827e751a24a6d5c62d790a663
             93b93111c1a55dd7421a10184974c7c5",
        );
        assert_eq!(text, want_ct);
    }
}
