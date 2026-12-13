//! Chapter 5: keys as text, and where randomness comes from. The `wg`
//! tool writes a 32-byte key as 44 characters of base64; pouch reads and
//! writes the same, so the two can swap keys. Real keys come from the
//! operating system (/dev/urandom); the book's runs use a seeded source
//! instead, so every byte repeats: test keys only.

use std::io::Read;

use crate::{blake2s, x25519};

const B64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// 32 bytes as 44 characters of base64, the way `wg` writes keys.
pub fn base64(bytes: &[u8; 32]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut n = [0u8; 3];
        n[..chunk.len()].copy_from_slice(chunk);
        let v = (n[0] as u32) << 16 | (n[1] as u32) << 8 | n[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(v >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// 44 characters of base64 back into 32 bytes.
pub fn unbase64(text: &str) -> Result<[u8; 32], String> {
    let bad = || format!("'{text}' is not a key: 44 characters of base64");
    let t = text.trim().as_bytes();
    if t.len() != 44 || &t[43..] != b"=" {
        return Err(bad());
    }
    let mut bits: u64 = 0;
    let mut out = Vec::with_capacity(33);
    for (i, c) in t[..43].iter().enumerate() {
        let v = B64.iter().position(|b| b == c).ok_or_else(bad)?;
        bits = bits << 6 | v as u64;
        if i % 4 == 3 {
            out.extend_from_slice(&bits.to_be_bytes()[5..]);
            bits = 0;
        }
    }
    // the last 3 characters carry 18 bits: 16 of key, 2 of zero
    out.extend_from_slice(&((bits >> 2) as u16).to_be_bytes());
    out.try_into().map_err(|_| bad())
}

/// Where randomness comes from: the OS, or (book runs only) a seeded
/// splitmix64, so every byte repeats.
pub enum Random {
    Os,
    Seeded(u64),
}

impl Random {
    /// POUCH_SEED set: seeded (plus `offset`, so two sides differ).
    pub fn from_env(offset: u64) -> Result<Random, String> {
        match std::env::var("POUCH_SEED") {
            Ok(s) => s
                .parse::<u64>()
                .map(|n| Random::Seeded(n.wrapping_add(offset)))
                .map_err(|_| format!("POUCH_SEED: '{s}' is not a number")),
            Err(_) => Ok(Random::Os),
        }
    }

    fn next(&mut self) -> u64 {
        match self {
            Random::Os => u64::from_le_bytes(os_bytes()),
            Random::Seeded(s) => {
                *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = *s;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
        }
    }

    pub fn index(&mut self) -> u32 {
        self.next() as u32
    }

    /// Fill `out` (chapter 8: a cookie reply's 24-byte nonce): one read
    /// from the OS for all of it, or the seeded source 8 bytes at a time.
    pub fn fill(&mut self, out: &mut [u8]) {
        match self {
            Random::Os => std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(out))
                .expect("/dev/urandom"),
            Random::Seeded(_) => {
                for c in out.chunks_mut(8) {
                    let n = c.len();
                    c.copy_from_slice(&self.next().to_le_bytes()[..n]);
                }
            }
        }
    }

    pub fn key(&mut self) -> [u8; 32] {
        let mut k = [0u8; 32];
        for c in k.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        x25519::clamp(k)
    }
}

fn os_bytes() -> [u8; 8] {
    let mut b = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("/dev/urandom");
    b
}

/// A TEST key for the book: Hash("pouch test key NAME SEED"), clamped.
/// The same on every machine, so never for anything real.
pub fn test_key(name: &str, seed: &str) -> [u8; 32] {
    let label = format!("pouch test key {name} {seed}");
    x25519::clamp(blake2s::hash(label.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_both_ways() {
        // RFC 7748 6.1: Alice's public key, as `wg pubkey` writes it
        let k = x25519::public_key(&[
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
            0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
            0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ]);
        let b = base64(&k);
        assert_eq!(b, "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=");
        assert_eq!(unbase64(&b), Ok(k));
        assert!(unbase64("hSDw").is_err());
    }

    #[test]
    fn seeded_is_the_same_every_time() {
        let (mut a, mut b) = (Random::Seeded(5), Random::Seeded(5));
        assert_eq!(a.key(), b.key());
        assert_eq!(a.index(), b.index());
    }
}
