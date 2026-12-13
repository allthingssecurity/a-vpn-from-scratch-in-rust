//! Chapter 5: the Noise IKpsk2 handshake, the recipe the protocol's two
//! first letters follow (the whitepaper, 5.4.2 and 5.4.3; Noise, revision
//! 34, sections 5 and 9). Two running values carry it: the chaining key
//! `ck`, a secret every agreement is stirred into, and the handshake hash
//! `h`, a fingerprint of everything said so far. Each seal along the way
//! uses `h` as its outside label, so a letter only opens for someone who
//! heard the same conversation.
//!
//! This module knows nothing of message types, indices or mac1
//! (messages.rs adds them). Its prologue and payloads are parameters, so
//! it can be checked against the published Noise test vector first
//! (pouch/tests/noise.rs), then used with the protocol's own prologue.
//!
//! Learning code: not audited, never for real secrets.

use crate::{aead, blake2s, kdf, x25519};

/// The protocol's construction string, 37 bytes (the whitepaper, 5.4).
pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

/// A key pair: the private 32 bytes, and the public 32 bytes made from
/// them, which anyone may see.
#[derive(Clone)]
pub struct KeyPair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl KeyPair {
    pub fn from_private(private: [u8; 32]) -> KeyPair {
        let public = x25519::public_key(&private);
        KeyPair { private, public }
    }
}

/// One key agreement: my private key with their public key. All zeros
/// (a public key from a small loop of the curve) is refused.
fn dh(mine: &KeyPair, theirs: &[u8; 32]) -> Result<[u8; 32], String> {
    x25519::shared_secret(&mine.private, theirs).map_err(|e| e.to_string())
}

/// The two running values, and a note of each step for the book's
/// output (what was stirred in, and ck and h after it).
#[derive(Clone)]
pub struct Chain {
    pub ck: [u8; 32],
    pub h: [u8; 32],
    pub steps: Vec<(String, [u8; 32], [u8; 32])>,
}

impl Chain {
    /// Ci := Hash(Construction); Hi := Hash(Ci ‖ prologue);
    /// Hi := Hash(Hi ‖ Sr_pub). Both sides start here, and both know
    /// the responder's public key before the first letter (the "K").
    pub fn start(prologue: &[u8], responder: &[u8; 32]) -> Chain {
        let ck = blake2s::hash(CONSTRUCTION);
        let mut c = Chain {
            ck,
            h: ck,
            steps: vec![],
        };
        c.note("start: Hash(construction)");
        c.mix_hash(prologue);
        c.note("prologue");
        c.mix_hash(responder);
        c.note("responder's static public key");
        c
    }

    fn note(&mut self, what: &str) {
        self.steps.push((what.to_string(), self.ck, self.h));
    }

    /// h := Hash(h ‖ data): the transcript grows by `data`.
    pub fn mix_hash(&mut self, data: &[u8]) {
        let mut b = blake2s::Blake2s::new(32);
        b.update(&self.h);
        b.update(data);
        self.h = b.finish().try_into().expect("32 bytes");
    }

    /// An ephemeral public key goes into both: ck := Kdf1(ck, e_pub)
    /// (Noise's psk rule), h := Hash(h ‖ e_pub).
    fn mix_ephemeral(&mut self, e_pub: &[u8; 32]) {
        self.ck = kdf::kdf1(&self.ck, e_pub);
        self.mix_hash(e_pub);
    }

    /// (ck, κ) := Kdf2(ck, secret): a new chaining key, and a key κ
    /// for the next seal.
    fn mix_key(&mut self, secret: &[u8; 32]) -> [u8; 32] {
        let (ck, k) = kdf::kdf2(&self.ck, secret);
        self.ck = ck;
        k
    }

    /// The extra lock slot: (ck, τ, κ) := Kdf3(ck, Q); h := Hash(h ‖ τ).
    fn mix_slot(&mut self, q: &[u8; 32]) -> [u8; 32] {
        let (ck, t, k) = kdf::kdf3(&self.ck, q);
        self.ck = ck;
        self.mix_hash(&t);
        k
    }

    /// Seal under κ with counter 0 and h as the outside label, then
    /// stir the sealed bytes into h.
    fn seal(&mut self, k: &[u8; 32], plain: &[u8]) -> Vec<u8> {
        let sealed = aead::seal(k, &aead::counter_nonce(0), &self.h, plain);
        self.mix_hash(&sealed);
        sealed
    }

    fn open(&mut self, k: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, String> {
        let plain = aead::open(k, &aead::counter_nonce(0), &self.h, sealed)?;
        self.mix_hash(sealed);
        Ok(plain)
    }

    /// The end: Kdf2(ck, nothing) gives two keys, the first for the
    /// initiator's letters, the second for the responder's (5.4.5).
    pub fn split(&self) -> ([u8; 32], [u8; 32]) {
        kdf::kdf2(&self.ck, &[])
    }
}

/// The side that writes first. It knows its own static key pair, the
/// responder's static public key, and a fresh ephemeral key pair.
pub struct Initiator {
    pub chain: Chain,
    s: KeyPair,
    e: KeyPair,
    rs: [u8; 32],
}

impl Initiator {
    pub fn new(
        prologue: &[u8],
        s: KeyPair,
        rs: [u8; 32],
        e: KeyPair,
    ) -> Initiator {
        let chain = Chain::start(prologue, &rs);
        Initiator { chain, s, e, rs }
    }

    /// Letter 1: e, es, s, ss, then the payload (5.4.2). Returns the
    /// ephemeral public key (32), the sealed static key (32 + 16) and the
    /// sealed payload (its length + 16), one after the other.
    pub fn write_first(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let c = &mut self.chain;
        let mut out = self.e.public.to_vec();
        c.mix_ephemeral(&self.e.public);
        c.note("e: Ira's ephemeral public key");
        let k = c.mix_key(&dh(&self.e, &self.rs)?);
        c.note("es: DH(Ira's ephemeral, Raghav's static)");
        out.extend(c.seal(&k, &self.s.public));
        c.note("s: Ira's static public key, sealed");
        let k = c.mix_key(&dh(&self.s, &self.rs)?);
        c.note("ss: DH(Ira's static, Raghav's static)");
        out.extend(c.seal(&k, payload));
        c.note("payload, sealed");
        Ok(out)
    }

    /// Letter 2, read: e, ee, se, the slot, then the payload (5.4.3).
    pub fn read_second(
        &mut self,
        body: &[u8],
        q: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        if body.len() < 32 + aead::TAG_LEN {
            return Err(format!("{} bytes is too short", body.len()));
        }
        let c = &mut self.chain;
        let re: [u8; 32] = body[..32].try_into().expect("32 bytes");
        c.mix_ephemeral(&re);
        c.note("e: Raghav's ephemeral public key");
        c.mix_key(&dh(&self.e, &re)?);
        c.note("ee: DH(Ira's ephemeral, Raghav's ephemeral)");
        c.mix_key(&dh(&self.s, &re)?);
        c.note("se: DH(Ira's static, Raghav's ephemeral)");
        let k = c.mix_slot(q);
        c.note("the extra lock slot");
        let payload = c.open(&k, &body[32..]).map_err(|e| {
            format!("Raghav's sealed payload does not open: {e}")
        })?;
        c.note("payload, opened");
        Ok(payload)
    }
}

/// The side that answers. It knows only its own static key pair until
/// letter 1 tells it who is writing.
pub struct Responder {
    pub chain: Chain,
    s: KeyPair,
    re: [u8; 32],
    rs: [u8; 32],
}

impl Responder {
    pub fn new(prologue: &[u8], s: KeyPair) -> Responder {
        let chain = Chain::start(prologue, &s.public);
        Responder {
            chain,
            s,
            re: [0; 32],
            rs: [0; 32],
        }
    }

    /// Letter 1, read. Returns the initiator's static public key (now
    /// known, and proven) and the payload.
    pub fn read_first(
        &mut self,
        body: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), String> {
        if body.len() < 32 + 48 + aead::TAG_LEN {
            return Err(format!("{} bytes is too short", body.len()));
        }
        let c = &mut self.chain;
        self.re = body[..32].try_into().expect("32 bytes");
        c.mix_ephemeral(&self.re);
        c.note("e: Ira's ephemeral public key");
        let k = c.mix_key(&dh(&self.s, &self.re)?);
        c.note("es: DH(Raghav's static, Ira's ephemeral)");
        let s = c
            .open(&k, &body[32..80])
            .map_err(|e| format!("the sealed static key does not open: {e}"))?;
        self.rs = s.try_into().expect("32 bytes");
        c.note("s: Ira's static public key, opened");
        let k = c.mix_key(&dh(&self.s, &self.rs)?);
        c.note("ss: DH(Raghav's static, Ira's static)");
        let payload = c
            .open(&k, &body[80..])
            .map_err(|e| format!("the sealed payload does not open: {e}"))?;
        c.note("payload, opened");
        Ok((self.rs, payload))
    }

    /// Letter 2: e, ee, se, the slot, then the payload.
    pub fn write_second(
        &mut self,
        e: &KeyPair,
        q: &[u8; 32],
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let c = &mut self.chain;
        let mut out = e.public.to_vec();
        c.mix_ephemeral(&e.public);
        c.note("e: Raghav's ephemeral public key");
        c.mix_key(&dh(e, &self.re)?);
        c.note("ee: DH(Raghav's ephemeral, Ira's ephemeral)");
        c.mix_key(&dh(e, &self.rs)?);
        c.note("se: DH(Raghav's ephemeral, Ira's static)");
        let k = c.mix_slot(q);
        c.note("the extra lock slot");
        out.extend(c.seal(&k, payload));
        c.note("payload, sealed");
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(b: u8) -> KeyPair {
        KeyPair::from_private([b; 32])
    }

    #[test]
    fn both_sides_end_with_the_same_keys() {
        let (si, sr) = (pair(1), pair(2));
        let mut i = Initiator::new(b"p", si.clone(), sr.public, pair(3));
        let mut r = Responder::new(b"p", sr);
        let m1 = i.write_first(b"hello").unwrap();
        let (who, said) = r.read_first(&m1).unwrap();
        assert_eq!((who, said.as_slice()), (si.public, &b"hello"[..]));
        let m2 = r.write_second(&pair(4), &[0; 32], b"").unwrap();
        assert_eq!(i.read_second(&m2, &[0; 32]).unwrap(), b"");
        assert_eq!(i.chain.h, r.chain.h);
        assert_eq!(i.chain.split(), r.chain.split());
    }

    #[test]
    fn a_wrong_responder_key_does_not_open() {
        let mut i = Initiator::new(b"p", pair(1), pair(9).public, pair(3));
        let mut r = Responder::new(b"p", pair(2));
        let m1 = i.write_first(b"hello").unwrap();
        assert!(r.read_first(&m1).is_err());
    }

    #[test]
    fn a_different_prologue_does_not_open() {
        let sr = pair(2);
        let mut i = Initiator::new(b"p", pair(1), sr.public, pair(3));
        let mut r = Responder::new(b"q", sr);
        assert!(r.read_first(&i.write_first(b"").unwrap()).is_err());
    }
}
