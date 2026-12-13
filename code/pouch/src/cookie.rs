//! Chapter 8: cookies, for a responder under a flood of letters 1
//! (the whitepaper, 5.3, 5.4.4 and 5.4.7). The responder keeps one random
//! secret, changed every 120 s. A cookie is a 16-byte keyed BLAKE2s of the
//! sender's IP address and UDP port under that secret: nothing is stored
//! per sender. Under load, a letter 1 without a fitting mac2 gets a 64-byte
//! cookie reply instead of an answer: the cookie sealed with
//! XChaCha20-Poly1305 under Hash("cookie--" ‖ the responder's public key),
//! with the letter's mac1 as associated data. The sender keeps the cookie
//! and, on its next letter 1, fills mac2: a keyed BLAKE2s, keyed with the
//! cookie, of every byte before mac2.
//!
//! Learning code: not audited, never for real secrets.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use crate::keys::Random;
use crate::{aead, blake2s, xchacha};

/// The cookie key is Hash(this ‖ the responder's static public key).
pub const LABEL_COOKIE: &[u8] = b"cookie--";
pub const COOKIE_REPLY: u8 = 3;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const COOKIE_LEN: usize = 16;
/// The whitepaper's 5.4.7: the secret "changes every two minutes".
pub const SECRET_MAX_AGE_MS: u64 = 120_000;
/// The kernel's messages.h: a cookie we hold is used for 120 - 5 = 115 s
/// only, so it is not used just as the responder changes its secret.
pub const COOKIE_LATENCY_MS: u64 = 5_000;

/// The fields of a cookie reply, by name and size, in order.
pub const FIELDS: [(&str, usize); 5] = [
    ("type", 1),
    ("reserved", 3),
    ("receiver index", 4),
    ("nonce", 24),
    ("cookie, sealed", 32),
];

/// Hash("cookie--" ‖ public): the key that seals cookie replies from the
/// owner of `public`. Anyone who knows the public key can make it.
pub fn cookie_key(public: &[u8; 32]) -> [u8; 32] {
    let mut b = blake2s::Blake2s::new(32);
    b.update(LABEL_COOKIE);
    b.update(public);
    b.finish().try_into().expect("32 bytes")
}

/// The bytes a cookie covers: the IP address (4 bytes, or 16 for IPv6),
/// then the UDP port, biggest byte first, as the kernel's cookie.c reads
/// them from the packet. `ip_only` is Raghav's quick fix: no port.
pub fn address_bytes(from: SocketAddr, ip_only: bool) -> Vec<u8> {
    let mut a = match from.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    if !ip_only {
        a.extend_from_slice(&from.port().to_be_bytes());
    }
    a
}

/// mac2 (5.4.4): keyed BLAKE2s, 16 bytes, keyed with the cookie, over
/// every byte before mac2 (mac1 included).
pub fn mac2(cookie: &[u8; COOKIE_LEN], msg: &[u8]) -> [u8; 16] {
    blake2s::mac(cookie, &msg[..msg.len() - 16])
}

/// The responder's side: one secret for everybody, nothing per sender.
pub struct Checker {
    secret: [u8; 32],
    born: Option<u64>,
    key: [u8; 32],
    /// Raghav's quick fix: the cookie covers the IP address only.
    pub ip_only: bool,
}

impl Checker {
    pub fn new(my_public: &[u8; 32]) -> Checker {
        Checker {
            secret: [0; 32],
            born: None,
            key: cookie_key(my_public),
            ip_only: false,
        }
    }

    /// The cookie for `from` now: Mac(secret, address and port). A new
    /// random secret first, if the old one is 120 s old.
    pub fn cookie(
        &mut self,
        from: SocketAddr,
        now: u64,
        rng: &mut Random,
    ) -> [u8; COOKIE_LEN] {
        if self.born.is_none_or(|b| now >= b + SECRET_MAX_AGE_MS) {
            self.secret = rng.key();
            self.born = Some(now);
        }
        blake2s::mac(&self.secret, &address_bytes(from, self.ip_only))
    }

    /// Does the letter's mac2 fit the cookie for the address it came from?
    pub fn mac2_fits(
        &mut self,
        msg: &[u8],
        from: SocketAddr,
        now: u64,
        rng: &mut Random,
    ) -> bool {
        // Chapter 16: too short for mac1 and mac2 is no fit, not a panic
        if msg.len() < 32 {
            return false;
        }
        let c = self.cookie(from, now, rng);
        aead::same(&mac2(&c, msg), &msg[msg.len() - 16..])
    }

    /// The cookie reply to `msg` (5.4.7): type 3, three zero bytes, the
    /// letter's sender index as receiver, a random 24-byte nonce, and the
    /// cookie sealed with the letter's mac1 as associated data.
    pub fn reply(
        &mut self,
        msg: &[u8],
        from: SocketAddr,
        now: u64,
        rng: &mut Random,
    ) -> [u8; COOKIE_REPLY_LEN] {
        let c = self.cookie(from, now, rng);
        let mut nonce = [0u8; xchacha::NONCE_LEN];
        rng.fill(&mut nonce);
        let mac1 = &msg[msg.len() - 32..msg.len() - 16];
        let sealed = xchacha::seal(&self.key, &nonce, mac1, &c);
        let mut out = [0u8; COOKIE_REPLY_LEN];
        out[0] = COOKIE_REPLY;
        out[4..8].copy_from_slice(&msg[4..8]);
        out[8..32].copy_from_slice(&nonce);
        out[32..].copy_from_slice(&sealed);
        out
    }
}

/// The initiator's side: the latest cookie from one peer, and the mac1 of
/// our last letter 1 to it (a cookie reply must be sealed over it).
pub struct Jar {
    key: [u8; 32],
    cookie: Option<([u8; COOKIE_LEN], u64)>,
    last_mac1: Option<[u8; 16]>,
}

impl Jar {
    pub fn new(peer_public: &[u8; 32]) -> Jar {
        Jar {
            key: cookie_key(peer_public),
            cookie: None,
            last_mac1: None,
        }
    }

    /// Our letter is about to go: remember its mac1, and fill mac2 if we
    /// hold a cookie younger than 115 s. The cookie's age, if used.
    pub fn sending(&mut self, msg: &mut [u8], now: u64) -> Option<u64> {
        let n = msg.len();
        self.last_mac1 = Some(msg[n - 32..n - 16].try_into().expect("16"));
        match self.cookie {
            Some((c, at))
                if now < at + SECRET_MAX_AGE_MS - COOKIE_LATENCY_MS =>
            {
                let m = mac2(&c, msg);
                msg[n - 16..].copy_from_slice(&m);
                Some(now - at)
            }
            _ => None,
        }
    }

    /// A cookie reply: open it with the mac1 we last sent, and keep the
    /// cookie. Nothing is resent now (the whitepaper, 6.6).
    pub fn received(
        &mut self,
        reply: &[u8],
        now: u64,
    ) -> Result<[u8; COOKIE_LEN], String> {
        if reply.len() != COOKIE_REPLY_LEN
            || !crate::messages::is_type(reply, COOKIE_REPLY)
        {
            return Err(format!(
                "not a 64-byte type-3 letter ({} bytes)",
                reply.len()
            ));
        }
        let mac1 = self.last_mac1.ok_or("we sent no letter 1")?;
        let nonce: [u8; 24] = reply[8..32].try_into().expect("24 bytes");
        let c = xchacha::open(&self.key, &nonce, &mac1, &reply[32..])?;
        let c: [u8; COOKIE_LEN] = c.try_into().expect("16 bytes");
        self.cookie = Some((c, now));
        self.last_mac1 = None; // the kernel's have_sent_mac1 = false
        Ok(c)
    }
}

/// "Under load": more than `limit` letters 1 arrived within one second.
/// It lasts until a whole second has passed without that, as in the
/// kernel's receive.c and wireguard-go's UnderLoadAfterTime.
pub struct Load {
    pub limit: u32,
    second: u64,
    count: u32,
    until: Option<u64>,
}

impl Load {
    pub fn new(limit: u32) -> Load {
        Load {
            limit,
            second: 0,
            count: 0,
            until: None,
        }
    }

    /// A letter 1 arrived at `now` (ms): are we under load?
    pub fn letter(&mut self, now: u64) -> bool {
        if now / 1000 != self.second {
            self.second = now / 1000;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        if self.count > self.limit {
            self.until = Some(now + 1000);
        }
        self.until.is_some_and(|u| now < u)
    }
}

/// A token bucket per source address: 20 letters a second, 5 at once
/// (the kernel's ratelimiter.c). Under load it is asked only after mac2
/// fits, so the address is known to be real.
#[derive(Default)]
pub struct Limiter {
    buckets: HashMap<IpAddr, (u64, u64)>,
}

/// 1000 ms / 20 letters: each letter costs 50 ms of tokens.
const COST: u64 = 50;
const BURST: u64 = 5 * COST;

impl Limiter {
    pub fn allow(&mut self, ip: IpAddr, now: u64) -> bool {
        if self.buckets.len() > 1 << 16 {
            self.buckets.clear(); // a bounded table, like the kernel's
        }
        let (tokens, last) = self.buckets.entry(ip).or_insert((BURST, now));
        let t = (*tokens + (now - *last)).min(BURST);
        *last = now;
        let ok = t >= COST;
        *tokens = if ok { t - COST } else { t };
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages;
    use crate::noise::KeyPair;

    fn letter1(to: &[u8; 32]) -> Vec<u8> {
        let now = messages::timestamp(1_797_120_000, 0);
        let s = KeyPair::from_private([1; 32]);
        let e = KeyPair::from_private([3; 32]);
        messages::initiation(&s, to, e, 7, now).unwrap().0.to_vec()
    }

    #[test]
    fn sizes() {
        assert_eq!(FIELDS.iter().map(|f| f.1).sum::<usize>(), 64);
        assert_eq!(LABEL_COOKIE.len(), 8);
    }

    #[test]
    fn a_cookie_round_trip() {
        let raghav = KeyPair::from_private([2; 32]);
        let mut rng = Random::Seeded(1);
        let mut checker = Checker::new(&raghav.public);
        let mut jar = Jar::new(&raghav.public);
        let ira: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let mut m = letter1(&raghav.public);
        assert_eq!(jar.sending(&mut m, 0), None);
        assert!(!checker.mac2_fits(&m, ira, 0, &mut rng));
        let r = checker.reply(&m, ira, 0, &mut rng);
        assert_eq!(&r[4..8], &7u32.to_le_bytes());
        let c = jar.received(&r, 10).unwrap();
        assert_eq!(c, checker.cookie(ira, 20, &mut rng));
        // the retry carries mac2, and it fits from Ira's address only
        let mut again = letter1(&raghav.public);
        assert_eq!(jar.sending(&mut again, 5_000), Some(4_990));
        assert!(checker.mac2_fits(&again, ira, 5_000, &mut rng));
        let port: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        let manav: SocketAddr = "192.0.2.3:51820".parse().unwrap();
        assert!(!checker.mac2_fits(&again, port, 5_000, &mut rng));
        assert!(!checker.mac2_fits(&again, manav, 5_000, &mut rng));
        // the quick fix: the same port trick now fits
        checker.ip_only = true;
        let c2 = checker.cookie(ira, 5_000, &mut rng);
        let mut m3 = letter1(&raghav.public);
        let n = m3.len();
        let m = mac2(&c2, &m3);
        m3[n - 16..].copy_from_slice(&m);
        assert!(checker.mac2_fits(&m3, port, 5_000, &mut rng));
        // after 115 s the jar stops using the cookie
        assert_eq!(jar.sending(&mut again, 125_000), None);
    }

    #[test]
    fn a_reply_is_bound_to_its_letter() {
        let raghav = KeyPair::from_private([2; 32]);
        let mut rng = Random::Seeded(2);
        let mut checker = Checker::new(&raghav.public);
        let mut jar = Jar::new(&raghav.public);
        let ira: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let mut m = letter1(&raghav.public);
        jar.sending(&mut m, 0);
        let mut other = m.clone();
        other[116] ^= 1; // another letter's mac1
        let r = checker.reply(&other, ira, 0, &mut rng);
        assert!(jar.received(&r, 0).is_err());
    }

    #[test]
    fn the_secret_changes_every_120_s() {
        let mut rng = Random::Seeded(3);
        let mut c = Checker::new(&[9; 32]);
        let a: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let first = c.cookie(a, 0, &mut rng);
        assert_eq!(c.cookie(a, 119_999, &mut rng), first);
        assert_ne!(c.cookie(a, 120_000, &mut rng), first);
    }

    #[test]
    fn load_and_limits() {
        let mut l = Load::new(50);
        assert!((0..50).all(|i| !l.letter(i)));
        assert!(l.letter(50)); // the 51st in one second
        assert!(l.letter(1_040)); // still within a second of it
        assert!(!l.letter(1_051));
        let mut r = Limiter::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let ok = (0..10).filter(|_| r.allow(ip, 0)).count();
        assert_eq!(ok, 5);
        assert!(r.allow(ip, 50));
    }
}
