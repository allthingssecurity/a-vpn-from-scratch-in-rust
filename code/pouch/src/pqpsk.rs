//! Chapter 15: a post-quantum pre-shared key, fresh every two minutes.
//!
//! The protocol's extra lock slot (chapter 5's psk2, 32 bytes) is filled
//! with a secret from ML-KEM-768 (FIPS 203), the vendored bedrock crate
//! used as a box: keygen gives a lockbox (ek, 1,184 bytes, sent in the
//! open) and its key (dk, 2,400 bytes, kept); encaps(ek) locks a fresh
//! 32-byte secret in, ct of 1,088 bytes; decaps(dk, ct) takes it out.
//!
//! One round, two small letters, carried as UDP to port 51821 between
//! the two tunnel addresses, so they travel inside the tunnel:
//!   OFFER   1, 0, 0, 0, round (4, LE), ek (1,184)   = 1,192 bytes
//!   ANSWER  2, 0, 0, 0, round (4, LE), ct (1,088)   = 1,096 bytes
//! Then both sides: psk = Kdf1(ss, LABEL ‖ offer's static public key ‖
//! answer's static public key ‖ round), chapter 4's KDF, so a secret made
//! for one pair of keys and one round fits nowhere else.
//!
//! pouch's own small protocol, not Rosenpass's and not analysed by
//! anyone: learning code, never for real secrets.

use bedrock::kpke::MIDDLE as ML_KEM_768;
use bedrock::mlkem;

use crate::keys::Random;
use crate::{blake2s, kdf};

pub const EK_LEN: usize = 1184;
pub const DK_LEN: usize = 2400;
pub const CT_LEN: usize = 1088;
pub const SS_LEN: usize = 32;
/// The UDP port both sides listen on, at their tunnel addresses.
pub const PORT: u16 = 51821;
pub const OFFER: u8 = 1;
pub const ANSWER: u8 = 2;
/// Raghav's quick fix only: a starting key sent as it is (see below).
pub const QUICK_START: u8 = 3;
pub const HEADER: usize = 8;
pub const OFFER_LEN: usize = HEADER + EK_LEN; // 1,192
pub const ANSWER_LEN: usize = HEADER + CT_LEN; // 1,096
const LABEL: &[u8] = b"pouch pq psk 1";

/// A lockbox: the open half anyone may lock with, and the key that opens.
pub struct Lockbox {
    pub ek: Vec<u8>,
    dk: Vec<u8>,
}

/// ML-KEM-768 KeyGen with d and z from `rng` (the OS, or the book's seed).
pub fn keygen(rng: &mut Random) -> Lockbox {
    let (mut d, mut z) = ([0u8; 32], [0u8; 32]);
    rng.fill(&mut d);
    rng.fill(&mut z);
    let (ek, dk) = mlkem::keygen_internal(&ML_KEM_768, &d, &z);
    Lockbox { ek, dk }
}

/// Encaps: check the lockbox, then lock a fresh secret m in.
pub fn encaps(
    ek: &[u8],
    rng: &mut Random,
) -> Result<([u8; SS_LEN], Vec<u8>), String> {
    mlkem::check_ek(&ML_KEM_768, ek)?;
    let mut m = [0u8; 32];
    rng.fill(&mut m);
    mlkem::encaps_internal(&ML_KEM_768, ek, &m)
}

/// Decaps: only the lockbox's own key opens what was locked in it.
pub fn decaps(b: &Lockbox, ct: &[u8]) -> Result<[u8; SS_LEN], String> {
    mlkem::decaps(&ML_KEM_768, &b.dk, ct)
}

/// The pre-shared key for one round, from the KEM's 32-byte secret.
pub fn derive(
    ss: &[u8; SS_LEN],
    offer_pub: &[u8; 32],
    answer_pub: &[u8; 32],
    round: u32,
) -> [u8; 32] {
    let mut input = LABEL.to_vec();
    input.extend_from_slice(offer_pub);
    input.extend_from_slice(answer_pub);
    input.extend_from_slice(&round.to_le_bytes());
    kdf::kdf1(ss, &input)
}

/// Raghav's quick fix: no KEM, the next key is the print of the last.
pub fn hash_forward(psk: &[u8; 32]) -> [u8; 32] {
    blake2s::hash(psk)
}

/// A short name for a key that gives nothing of it away: the first 4
/// bytes of its BLAKE2s print, so two logs can be compared.
pub fn fingerprint(psk: &[u8; 32]) -> String {
    let h = blake2s::hash(psk);
    h[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn letter(kind: u8, round: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0, 0, 0];
    out.extend_from_slice(&round.to_le_bytes());
    out.extend_from_slice(body);
    out
}

pub enum Letter {
    Offer { round: u32, ek: Vec<u8> },
    Answer { round: u32, ct: Vec<u8> },
    QuickStart { round: u32, psk: [u8; 32] },
}

/// Read one letter; anything of the wrong size or type is an error.
pub fn read(msg: &[u8]) -> Result<Letter, String> {
    if msg.len() < HEADER || msg[1..4] != [0, 0, 0] {
        return Err(format!("{} bytes: not a pq letter", msg.len()));
    }
    let round = u32::from_le_bytes(msg[4..8].try_into().expect("4 bytes"));
    let body = &msg[HEADER..];
    match (msg[0], body.len()) {
        (OFFER, EK_LEN) => Ok(Letter::Offer {
            round,
            ek: body.to_vec(),
        }),
        (ANSWER, CT_LEN) => Ok(Letter::Answer {
            round,
            ct: body.to_vec(),
        }),
        (QUICK_START, 32) => Ok(Letter::QuickStart {
            round,
            psk: body.try_into().expect("32 bytes"),
        }),
        (t, n) => Err(format!("type {t} with {n} bytes: not a pq letter")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Sends a fresh lockbox each round, opens the answer (Raghav).
    Offer,
    /// Locks a secret into each lockbox it gets (Ira).
    Answer,
}

/// What one side did with a letter: a letter to send back, and a new
/// key for the slot.
#[derive(Default)]
pub struct Step {
    pub reply: Option<Vec<u8>>,
    pub psk: Option<(u32, [u8; 32])>,
}

/// One side of the exchange, for one peer.
pub struct Exchange {
    pub role: Role,
    mine: [u8; 32],
    theirs: [u8; 32],
    pub round: u32,
    lockbox: Option<Lockbox>,
    /// Raghav's quick fix (--quick-fix-hash-forward): one starting key
    /// sent inside the tunnel, then each round hashes the last forward.
    pub quick: bool,
    last: Option<[u8; 32]>,
    /// The answering side's last answer, sent again if the same offer
    /// comes twice (the offer is sent again when no answer comes).
    answered: Option<Vec<u8>>,
}

impl Exchange {
    pub fn new(role: Role, mine: [u8; 32], theirs: [u8; 32]) -> Exchange {
        Exchange {
            role,
            mine,
            theirs,
            round: 0,
            lockbox: None,
            quick: false,
            last: None,
            answered: None,
        }
    }

    fn keys(&self) -> (&[u8; 32], &[u8; 32]) {
        match self.role {
            Role::Offer => (&self.mine, &self.theirs),
            Role::Answer => (&self.theirs, &self.mine),
        }
    }

    /// The offering side starts a round: a fresh lockbox, its open half
    /// in a 1,192-byte letter. (The quick fix: a starting key in the
    /// first round, then nothing to send.)
    pub fn start(&mut self, rng: &mut Random) -> Step {
        self.round += 1;
        if self.quick {
            let psk = match self.last {
                None => {
                    let mut k = [0u8; 32];
                    rng.fill(&mut k);
                    k
                }
                Some(old) => hash_forward(&old),
            };
            self.last = Some(psk);
            let reply = (self.round == 1)
                .then(|| letter(QUICK_START, self.round, &psk));
            return Step {
                reply,
                psk: Some((self.round, psk)),
            };
        }
        let b = keygen(rng);
        let reply = Some(letter(OFFER, self.round, &b.ek));
        self.lockbox = Some(b);
        Step { reply, psk: None }
    }

    /// A letter from the other side.
    pub fn take(
        &mut self,
        msg: &[u8],
        rng: &mut Random,
    ) -> Result<Step, String> {
        match (self.role, read(msg)?) {
            (Role::Answer, Letter::Offer { round, .. })
                if round == self.round && self.answered.is_some() =>
            {
                Ok(Step {
                    reply: self.answered.clone(),
                    psk: None,
                })
            }
            (Role::Answer, Letter::Offer { round, ek }) => {
                let (ss, ct) = encaps(&ek, rng)?;
                let (o, a) = self.keys();
                let psk = derive(&ss, o, a, round);
                self.round = round;
                self.answered = Some(letter(ANSWER, round, &ct));
                Ok(Step {
                    reply: self.answered.clone(),
                    psk: Some((round, psk)),
                })
            }
            (Role::Offer, Letter::Answer { round, ct }) => {
                if round != self.round {
                    return Err(format!(
                        "an answer for round {round}, we are at {}",
                        self.round
                    ));
                }
                let b = self.lockbox.take().ok_or("no lockbox waiting")?;
                let ss = decaps(&b, &ct)?;
                let (o, a) = self.keys();
                Ok(Step {
                    reply: None,
                    psk: Some((round, derive(&ss, o, a, round))),
                })
            }
            // the same starting key again (it is resent): nothing new
            (Role::Answer, Letter::QuickStart { round, .. })
                if self.quick && round == self.round =>
            {
                Ok(Step {
                    reply: None,
                    psk: None,
                })
            }
            (Role::Answer, Letter::QuickStart { round, psk }) => {
                self.quick = true;
                self.round = round;
                self.last = Some(psk);
                Ok(Step {
                    reply: None,
                    psk: Some((round, psk)),
                })
            }
            _ => Err("a pq letter this side does not expect".into()),
        }
    }

    /// The quick fix's answering side: each later round, the print of
    /// the last key, with no letter at all.
    pub fn quick_next(&mut self) -> Option<(u32, [u8; 32])> {
        let old = self.last?;
        self.round += 1;
        let psk = hash_forward(&old);
        self.last = Some(psk);
        Some((self.round, psk))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_for_ml_kem_768() {
        let mut rng = Random::Seeded(15);
        let b = keygen(&mut rng);
        assert_eq!((b.ek.len(), b.dk.len()), (EK_LEN, DK_LEN));
        let (ss, ct) = encaps(&b.ek, &mut rng).unwrap();
        assert_eq!((ss.len(), ct.len()), (SS_LEN, CT_LEN));
        assert_eq!((OFFER_LEN, ANSWER_LEN), (1192, 1096));
    }

    #[test]
    fn the_lockbox_opens_only_with_its_own_key() {
        let mut rng = Random::Seeded(15);
        let (b, other) = (keygen(&mut rng), keygen(&mut rng));
        let (ss, ct) = encaps(&b.ek, &mut rng).unwrap();
        assert_eq!(decaps(&b, &ct).unwrap(), ss);
        // the wrong key gives a different 32 bytes, not an error
        assert_ne!(decaps(&other, &ct).unwrap(), ss);
    }

    #[test]
    fn both_sides_put_the_same_key_in_the_slot() {
        let (r, i) = ([2u8; 32], [1u8; 32]);
        let mut raghav = Exchange::new(Role::Offer, r, i);
        let mut ira = Exchange::new(Role::Answer, i, r);
        let mut rng = Random::Seeded(15);
        for round in 1..=3 {
            let offer = raghav.start(&mut rng).reply.unwrap();
            assert_eq!(offer.len(), OFFER_LEN);
            let s = ira.take(&offer, &mut rng).unwrap();
            let answer = s.reply.unwrap();
            assert_eq!(answer.len(), ANSWER_LEN);
            let back = raghav.take(&answer, &mut rng).unwrap();
            assert_eq!(back.psk, s.psk);
            assert_eq!(back.psk.unwrap().0, round);
        }
    }

    #[test]
    fn an_offer_sent_twice_gets_the_same_answer() {
        let mut raghav = Exchange::new(Role::Offer, [2; 32], [1; 32]);
        let mut ira = Exchange::new(Role::Answer, [1; 32], [2; 32]);
        let mut rng = Random::Seeded(15);
        let offer = raghav.start(&mut rng).reply.unwrap();
        let first = ira.take(&offer, &mut rng).unwrap();
        let again = ira.take(&offer, &mut rng).unwrap();
        assert_eq!(first.reply, again.reply);
        assert!(again.psk.is_none());
    }

    #[test]
    fn the_key_depends_on_the_pair_and_the_round() {
        let ss = [7u8; 32];
        let k = derive(&ss, &[1; 32], &[2; 32], 1);
        assert_ne!(k, derive(&ss, &[2; 32], &[1; 32], 1));
        assert_ne!(k, derive(&ss, &[1; 32], &[2; 32], 2));
    }

    #[test]
    fn a_changed_answer_gives_a_different_key() {
        let mut raghav = Exchange::new(Role::Offer, [2; 32], [1; 32]);
        let mut ira = Exchange::new(Role::Answer, [1; 32], [2; 32]);
        let mut rng = Random::Seeded(15);
        let offer = raghav.start(&mut rng).reply.unwrap();
        let s = ira.take(&offer, &mut rng).unwrap();
        let mut answer = s.reply.unwrap();
        answer[100] ^= 1;
        let back = raghav.take(&answer, &mut rng).unwrap();
        assert_ne!(back.psk.unwrap().1, s.psk.unwrap().1);
    }

    #[test]
    fn letters_of_the_wrong_size_are_refused() {
        assert!(read(&[1, 0, 0, 0, 1, 0, 0, 0, 9]).is_err());
        assert!(read(&[]).is_err());
    }
}
