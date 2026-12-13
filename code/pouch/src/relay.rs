//! Chapter 13: Tanvi's relay. When no knock gets through, both sides
//! connect OUT to a small server outside every gate, over TCP, and it
//! forwards each sealed letter to the connection registered for the
//! destination's public key. It never holds a tunnel key, so it sees
//! only the outside of each letter: who, to whom, when, how big.
//!
//! On a TCP stream the bytes run together, so every message is a frame:
//!   2 bytes   the length of what follows, big-endian (as UDP's length)
//!   1 byte    the frame's type
//!   the rest  the type's payload
//!
//! The frames, client (C) and relay (T):
//!   C: I_AM       32 bytes, my public key
//!   T: CHALLENGE  32 random bytes, new for every connection
//!   C: PROOF      32 bytes: Hmac(Kdf1(LABEL, X25519(mine, relay's)),
//!                 challenge ‖ my public key ‖ the relay's public key)
//!   T: WELCOME    nothing: the key is registered to this connection
//!   T: REFUSED    a reason, in text; the connection closes
//!   C: SEND       32 bytes, the destination's key, then a letter
//!   T: FROM       32 bytes, the sender's key, then the letter
//!
//! The proof is chapter 5's key agreement and chapter 4's KDF and HMAC:
//! only the holder of the private key behind I_AM, or the relay, can
//! compute it, and a fresh challenge makes an old proof useless.
//! Learning code: not audited, never for real secrets.

use std::io::{self, Read};
use std::net::SocketAddr;

use crate::{aead, hmac, kdf, punch, stun, x25519};

pub const I_AM: u8 = 1;
pub const CHALLENGE: u8 = 2;
pub const PROOF: u8 = 3;
pub const WELCOME: u8 = 4;
pub const REFUSED: u8 = 5;
pub const SEND: u8 = 6;
pub const FROM: u8 = 7;

/// The 2-byte length prefix.
pub const PREFIX: usize = 2;
/// The prefix, the type byte and a 32-byte key: what a letter gains.
pub const FRAME_OVERHEAD: usize = PREFIX + 1 + 32;

/// Stirred into the proof's key, so it is good for nothing else.
pub const LABEL: &[u8] = b"pouch relay proof v1";

/// One frame: the length of type and payload, then both.
pub fn frame(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let n = 1 + parts.iter().map(|p| p.len()).sum::<usize>();
    assert!(n <= u16::MAX as usize, "a frame holds at most 65,535 bytes");
    let mut out = Vec::with_capacity(PREFIX + n);
    out.extend_from_slice(&(n as u16).to_be_bytes());
    out.push(kind);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// Read one frame from a stream: two bytes of length, then exactly that
/// many. Returns the type and the payload.
pub fn read_frame(r: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut len = [0u8; PREFIX];
    r.read_exact(&mut len)?;
    let n = u16::from_be_bytes(len) as usize;
    if n == 0 {
        let e = "a frame of length 0: no type byte";
        return Err(io::Error::new(io::ErrorKind::InvalidData, e));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    let kind = body.remove(0);
    Ok((kind, body))
}

/// A 32-byte key at the front of a payload, and the rest.
pub fn split_key(payload: &[u8]) -> Result<([u8; 32], &[u8]), String> {
    if payload.len() < 32 {
        return Err(format!("{} bytes: no 32-byte key", payload.len()));
    }
    let key = payload[..32].try_into().expect("32");
    Ok((key, &payload[32..]))
}

/// The proof of holding the private key behind `client`: either side
/// computes it from its own private key and the other's public key.
pub fn proof(
    mine: &[u8; 32],
    theirs: &[u8; 32],
    challenge: &[u8; 32],
    client: &[u8; 32],
    relay: &[u8; 32],
) -> Result<[u8; 32], String> {
    let shared = x25519::shared_secret(mine, theirs)
        .map_err(|_| "that public key gives an all-zero secret")?;
    let key = kdf::kdf1(LABEL, &shared);
    Ok(hmac::hmac_parts(&key, &[challenge, client, relay]))
}

/// The relay's check: does `got` fit, for this client and challenge?
pub fn check(
    relay_private: &[u8; 32],
    relay: &[u8; 32],
    client: &[u8; 32],
    challenge: &[u8; 32],
    got: &[u8],
) -> bool {
    match proof(relay_private, client, challenge, client, relay) {
        Ok(want) => aead::same(&want, got),
        Err(_) => false,
    }
}

/// Chapter 13: while a peer goes through the relay, try the direct way
/// again now and then: ask STUN where our letters come from now, tell
/// the meeting point, and knock five times at the address it gives. An
/// answered knock means the hole is open, and the peer moves off the
/// relay. Pure: the caller sends what it returns and feeds in what
/// arrives.
pub struct Retry {
    pub every: u64,
    next: u64,
    stage: Stage,
    /// Attempts started so far.
    pub tries: u32,
}

enum Stage {
    Rest,
    Asked {
        id: [u8; 12],
        at: u64,
    },
    Told {
        line: String,
        at: u64,
        sent: u32,
    },
    Knocking {
        peer: SocketAddr,
        ids: Vec<[u8; 12]>,
        at: u64,
    },
}

/// Where the retry sends its small letters, and the names it pairs.
pub struct Where<'a> {
    pub stun: SocketAddr,
    pub meet: SocketAddr,
    pub me: &'a str,
    pub want: &'a str,
}

/// A letter to send, where to, and a line for the log.
pub type Out = (Vec<u8>, SocketAddr, String);

const KNOCKS: usize = 5;
const KNOCK_EVERY: u64 = 200;
const WAIT: u64 = 1000;

impl Retry {
    pub fn new(every: u64, now: u64) -> Retry {
        Retry {
            every,
            next: now + every,
            stage: Stage::Rest,
            tries: 0,
        }
    }

    fn rest(&mut self, now: u64) {
        self.stage = Stage::Rest;
        self.next = now + self.every;
    }

    /// Called every few milliseconds: anything to send now? `id` is a
    /// fresh transaction ID, used if a STUN question or a knock is due.
    pub fn due(&mut self, now: u64, id: [u8; 12], w: &Where) -> Option<Out> {
        match &mut self.stage {
            Stage::Rest if now >= self.next => {
                self.tries += 1;
                self.stage = Stage::Asked { id, at: now };
                let why = format!("try {}: ask STUN again", self.tries);
                Some((stun::request(&id), w.stun, why))
            }
            Stage::Asked { at, .. } if now >= *at + WAIT => {
                self.rest(now);
                None
            }
            Stage::Told { line, at, sent } if now >= *at + WAIT => {
                if *sent >= 3 {
                    self.rest(now);
                    return None;
                }
                *sent += 1;
                *at = now;
                let m = line.clone().into_bytes();
                Some((m, w.meet, "tell the meeting point again".into()))
            }
            Stage::Knocking { peer, ids, at } if now >= *at + KNOCK_EVERY => {
                if ids.len() >= KNOCKS {
                    if now >= *at + WAIT {
                        self.rest(now);
                    }
                    return None;
                }
                ids.push(id);
                *at = now;
                let why = format!("knock {} of {KNOCKS}", ids.len());
                Some((stun::request(&id), *peer, why))
            }
            _ => None,
        }
    }

    /// A letter that arrived on the tunnel's socket and is not a tunnel
    /// letter: is it the next step? Returns a letter to send at once,
    /// and Some(address) when a knock there was answered.
    pub fn heard(
        &mut self,
        msg: &[u8],
        from: SocketAddr,
        now: u64,
        w: &Where,
    ) -> (Option<Out>, Option<SocketAddr>) {
        if from == w.meet {
            let text = String::from_utf8_lossy(msg);
            let Ok((who, at)) = punch::parse_answer(&text) else {
                return (None, None);
            };
            let waiting = matches!(
                self.stage,
                Stage::Told { .. } | Stage::Knocking { .. }
            );
            if who == w.want && waiting {
                // the newest answer wins: knock there, from the start
                self.stage = Stage::Knocking {
                    peer: at,
                    ids: vec![],
                    at: now.saturating_sub(KNOCK_EVERY),
                };
            }
            return (None, None);
        }
        let Ok(m) = stun::parse(msg) else {
            return (None, None);
        };
        if m.kind != stun::BINDING_RESPONSE {
            return (None, None);
        }
        match &self.stage {
            Stage::Asked { id, .. } if *id == m.id && from == w.stun => {
                let Ok(outside) = stun::mapped(&m) else {
                    return (None, None);
                };
                let line = punch::meet_request(w.me, outside, w.want);
                self.stage = Stage::Told {
                    line: line.clone(),
                    at: now,
                    sent: 1,
                };
                let why =
                    format!("STUN says {outside}; tell the meeting point");
                (Some((line.into_bytes(), w.meet, why)), None)
            }
            Stage::Knocking { peer, ids, .. }
                if from == *peer && ids.contains(&m.id) =>
            {
                let through = *peer;
                self.rest(now);
                (None, Some(through))
            }
            _ => (None, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::test_key;

    #[test]
    fn frame_of_a_148_byte_letter() {
        // chapter 13's worked example: 1 + 32 + 148 = 181 = 0x00b5
        let key = [0xab; 32];
        let f = frame(SEND, &[&key, &[1u8; 148]]);
        assert_eq!(f.len(), 2 + 181);
        assert_eq!(&f[..3], &[0x00, 0xb5, SEND]);
        assert_eq!(f.len(), FRAME_OVERHEAD + 148);
    }

    #[test]
    fn frames_that_run_together_come_apart() {
        // two frames in one read, as TCP may deliver them
        let mut stream = frame(SEND, &[b"abc"]);
        stream.extend(frame(WELCOME, &[]));
        assert_eq!(stream, [0, 4, 6, b'a', b'b', b'c', 0, 1, 4]);
        let mut r = &stream[..];
        assert_eq!(read_frame(&mut r).unwrap(), (SEND, b"abc".to_vec()));
        assert_eq!(read_frame(&mut r).unwrap(), (WELCOME, vec![]));
        assert!(read_frame(&mut r).is_err(), "nothing left");
    }

    #[test]
    fn a_frame_cut_short_is_an_error_not_a_panic() {
        let mut r: &[u8] = &[0, 9, 6, 1, 2];
        assert!(read_frame(&mut r).is_err());
        let mut z: &[u8] = &[0, 0];
        assert!(read_frame(&mut z).is_err());
        assert!(split_key(&[0; 31]).is_err());
    }

    #[test]
    fn relay_proof_fits_only_with_the_private_key() {
        let raghav = test_key("raghav", "20261213");
        let tanvi = test_key("tanvi", "20261213");
        let manav = test_key("manav", "20261213");
        let (r_pub, t_pub) =
            (x25519::public_key(&raghav), x25519::public_key(&tanvi));
        let challenge = [7u8; 32];
        // Raghav: his private key and the relay's public key
        let p = proof(&raghav, &t_pub, &challenge, &r_pub, &t_pub).unwrap();
        assert!(check(&tanvi, &t_pub, &r_pub, &challenge, &p));
        // Manav claims Raghav's key, but has only his own private key
        let m = proof(&manav, &t_pub, &challenge, &r_pub, &t_pub).unwrap();
        assert!(!check(&tanvi, &t_pub, &r_pub, &challenge, &m));
        // an old proof does not fit a new challenge
        assert!(!check(&tanvi, &t_pub, &r_pub, &[8u8; 32], &p));
    }

    #[test]
    fn retry_asks_tells_knocks_and_moves() {
        let (stun_at, meet, peer, me_out): (
            SocketAddr,
            SocketAddr,
            SocketAddr,
            SocketAddr,
        ) = (
            "192.0.2.50:3478".parse().unwrap(),
            "192.0.2.50:3479".parse().unwrap(),
            "198.51.100.7:51820".parse().unwrap(),
            "203.0.113.20:51820".parse().unwrap(),
        );
        let w = Where {
            stun: stun_at,
            meet,
            me: "Ira",
            want: "Raghav",
        };
        let mut r = Retry::new(20_000, 0);
        assert!(r.due(19_999, [1; 12], &w).is_none());
        let (q, to, _) = r.due(20_000, [1; 12], &w).expect("STUN");
        assert_eq!((q.len(), to), (28, stun_at));
        let answer = stun::response(&[1; 12], me_out);
        let (tell, _) = r.heard(&answer, stun_at, 20_001, &w);
        let (line, to, _) = tell.expect("the meeting point");
        assert_eq!(to, meet);
        assert_eq!(line, b"meet Ira 203.0.113.20:51820 Raghav");
        let said = punch::meet_answer("Raghav", peer);
        assert_eq!(r.heard(said.as_bytes(), meet, 20_002, &w), (None, None));
        let (k, to, _) = r.due(20_002, [2; 12], &w).expect("knock 1");
        assert_eq!((k.len(), to), (28, peer));
        let back = stun::response(&[2; 12], me_out);
        assert_eq!(r.heard(&back, peer, 20_003, &w).1, Some(peer));
        // and then it rests until the next try
        assert!(r.due(20_004, [3; 12], &w).is_none());
    }
}
