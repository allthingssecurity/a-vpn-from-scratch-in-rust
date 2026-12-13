//! Chapter 14: the family register, kept by a small coordination server
//! on Tanvi's machine. It holds who is in the family, each device's
//! public key and mesh address, where each device was last seen (its
//! candidates: IPv6, inside, outside), and the rules for who may reach
//! whom. It never holds a private key and it carries no letters.
//!
//! Four pieces, each from tools the book already has:
//!   - the invitation: 86 bytes (Tanvi's address and port, her server's
//!     public key, the admin's public key, a one-time token), written as
//!     116 characters of base64 to pass on by hand or by QR code;
//!   - the talk with the server: both sides send 32 random bytes, and
//!     the key agreement of the two static keys (chapter 5) with Kdf2
//!     (chapter 4) gives one key per direction; every message after that
//!     is sealed with chapter 3's ChaCha20-Poly1305, counter as nonce.
//!     Only the holder of the server's private key can open the device's
//!     first message or seal an answer that opens: the key check of
//!     chapter 13, the other way round;
//!   - the admin's approval: for each member M and each device D, a tag
//!     Hmac(Kdf1(LABEL, X25519(admin, D)), M's name, owner, address and
//!     key). D checks it with its own private key and the admin's public
//!     key (from the invitation), so a member the server adds by itself
//!     has no tag that fits;
//!   - the rules: `group NAME = DEVICES` and `WHO -> DEVICES [tcp/PORT]`,
//!     turned by the server into each device's view (only the peers it
//!     may reach or be reached by), and on each device into a filter.
//!
//! Learning code: not audited, never for real secrets.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::{aead, hmac, kdf, x25519};

/// Stirred into the approval key, so it is good for nothing else.
pub const APPROVE_LABEL: &[u8] = b"pouch coord approval v1";
/// Stirred into the two keys of the talk with the server.
pub const TALK_LABEL: &[u8] = b"pouch coord talk v1";
/// An invitation's bytes: 4 + 2 + 32 + 32 + 16.
pub const INVITE_LEN: usize = 86;

const B64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Any number of bytes as base64 (chapter 5's alphabet, `=` padding).
pub fn b64(bytes: &[u8]) -> String {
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

/// Base64 back into bytes.
pub fn unb64(text: &str) -> Result<Vec<u8>, String> {
    let t = text.trim().trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(t.len() * 3 / 4);
    let (mut bits, mut have) = (0u32, 0);
    for c in t {
        let v = B64
            .iter()
            .position(|b| b == c)
            .ok_or(format!("'{}' is not base64", *c as char))?;
        bits = bits << 6 | v as u32;
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    Ok(out)
}

/// What Raghav gives a new device, in person or by message.
#[derive(Clone, Debug, PartialEq)]
pub struct Invitation {
    pub coord: SocketAddrV4,
    pub coord_key: [u8; 32],
    /// All zeros in the very first invitation: whoever joins with it
    /// becomes the admin.
    pub admin_key: [u8; 32],
    pub token: [u8; 16],
}

impl Invitation {
    pub fn encode(&self) -> String {
        let mut b = Vec::with_capacity(INVITE_LEN);
        b.extend_from_slice(&self.coord.ip().octets());
        b.extend_from_slice(&self.coord.port().to_be_bytes());
        b.extend_from_slice(&self.coord_key);
        b.extend_from_slice(&self.admin_key);
        b.extend_from_slice(&self.token);
        b64(&b)
    }

    pub fn decode(text: &str) -> Result<Invitation, String> {
        let b = unb64(text)?;
        if b.len() != INVITE_LEN {
            return Err(format!(
                "an invitation is {INVITE_LEN} bytes, this one {}",
                b.len()
            ));
        }
        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
        let port = u16::from_be_bytes([b[4], b[5]]);
        let key = |at: usize| -> [u8; 32] {
            b[at..at + 32].try_into().expect("32 bytes")
        };
        Ok(Invitation {
            coord: SocketAddrV4::new(ip, port),
            coord_key: key(6),
            admin_key: key(38),
            token: b[70..86].try_into().expect("16 bytes"),
        })
    }
}

/// What one device may start toward another.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ports {
    None,
    Any,
    Tcp(u16),
}

impl Ports {
    pub fn text(self) -> String {
        match self {
            Ports::None => "none".into(),
            Ports::Any => "any".into(),
            Ports::Tcp(p) => format!("tcp/{p}"),
        }
    }

    pub fn parse(s: &str) -> Result<Ports, String> {
        match s {
            "none" => Ok(Ports::None),
            "any" => Ok(Ports::Any),
            _ => s
                .strip_prefix("tcp/")
                .and_then(|p| p.parse().ok())
                .map(Ports::Tcp)
                .ok_or(format!("'{s}' is not none, any or tcp/PORT")),
        }
    }

    /// The wider of two grants.
    fn or(self, other: Ports) -> Ports {
        match (self, other) {
            (Ports::Any, _) | (_, Ports::Any) => Ports::Any,
            (Ports::None, x) | (x, Ports::None) => x,
            (a, _) => a,
        }
    }
}

/// One member of the family, as the register keeps it.
#[derive(Clone, Debug)]
pub struct Member {
    pub name: String,
    pub owner: String,
    pub addr: Ipv4Addr,
    pub key: [u8; 32],
    /// "pouch", or "kernel" for a member that speaks only the protocol
    /// (it cannot knock or use the relay).
    pub kind: String,
}

/// The register's page of rules.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    groups: Vec<(String, Vec<String>)>,
    /// (who: people or devices, to: devices, ports)
    lines: Vec<(Vec<String>, Vec<String>, Ports)>,
}

impl Rules {
    /// `group NAME = A B C` and `WHO [WHO...] -> A [B...] [tcp/PORT]`;
    /// `#` starts a comment.
    pub fn parse(text: &str) -> Result<Rules, String> {
        let mut r = Rules::default();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let bad = |why: &str| format!("rules line {}: {why}", n + 1);
            if let Some(rest) = line.strip_prefix("group ") {
                let (name, list) = rest.split_once('=').ok_or(bad("no ="))?;
                let list = list.split_whitespace().map(String::from).collect();
                r.groups.push((name.trim().to_string(), list));
                continue;
            }
            let (who, to) = line.split_once("->").ok_or(bad("no ->"))?;
            let who: Vec<String> =
                who.split_whitespace().map(String::from).collect();
            let mut to: Vec<String> =
                to.split_whitespace().map(String::from).collect();
            let ports = match to.last() {
                Some(t) if t.starts_with("tcp/") => {
                    Ports::parse(&to.pop().expect("a last word"))?
                }
                _ => Ports::Any,
            };
            if who.is_empty() || to.is_empty() {
                return Err(bad("a rule needs someone on each side"));
            }
            r.lines.push((who, to, ports));
        }
        Ok(r)
    }

    fn names(&self, list: &[String]) -> Vec<String> {
        let mut out = vec![];
        for w in list {
            match self.groups.iter().find(|g| g.0 == *w) {
                Some(g) => out.extend(g.1.iter().cloned()),
                None => out.push(w.clone()),
            }
        }
        out
    }

    /// What `from` may start toward `to`. A rule's left side names
    /// people (owners) or devices; its right side names devices.
    pub fn may(&self, from: &Member, to: &Member) -> Ports {
        let mut p = Ports::None;
        if from.name == to.name {
            return p;
        }
        for (who, dest, ports) in &self.lines {
            let who = self.names(who);
            let hit = who.iter().any(|w| *w == from.owner || *w == from.name);
            if hit && self.names(dest).contains(&to.name) {
                p = p.or(*ports);
            }
        }
        p
    }
}

/// Where a device may be reached: its own IPv6 address, its inside
/// IPv4 address, and the outside one STUN saw; and whether its gate
/// writes a new port for every destination (two STUN servers saw two).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Candidates {
    pub v6: Option<SocketAddr>,
    pub inside: Option<SocketAddr>,
    pub outside: Option<SocketAddr>,
    pub strict: bool,
}

impl Candidates {
    pub fn text(&self) -> String {
        let mut w = vec![];
        if let Some(a) = self.v6 {
            w.push(format!("v6={a}"));
        }
        if let Some(a) = self.inside {
            w.push(format!("in={a}"));
        }
        if let Some(a) = self.outside {
            w.push(format!("out={a}"));
        }
        if self.strict {
            w.push("strict".into());
        }
        if w.is_empty() {
            "-".into()
        } else {
            w.join(" ")
        }
    }

    pub fn parse(words: &[&str]) -> Result<Candidates, String> {
        let mut c = Candidates::default();
        let addr = |s: &str| -> Result<SocketAddr, String> {
            s.parse().map_err(|_| format!("'{s}' is not IP:PORT"))
        };
        for w in words {
            match w.split_once('=') {
                Some(("v6", a)) => c.v6 = Some(addr(a)?),
                Some(("in", a)) => c.inside = Some(addr(a)?),
                Some(("out", a)) => c.outside = Some(addr(a)?),
                None if *w == "strict" => c.strict = true,
                None if *w == "-" => {}
                _ => return Err(format!("'{w}' is not a candidate")),
            }
        }
        Ok(c)
    }

    /// Where to knock at `them`, best first: IPv6 when both have it
    /// (no rewriting, no ports to guess), the inside address when both
    /// sit behind the same gate, then the outside address. Each with a
    /// word for the log.
    pub fn order(&self, them: &Candidates) -> Vec<(&'static str, SocketAddr)> {
        let mut out = vec![];
        if let (Some(_), Some(a)) = (self.v6, them.v6) {
            out.push(("IPv6", a));
        }
        let same_gate = self.outside.is_some()
            && self.outside.map(|a| a.ip()) == them.outside.map(|a| a.ip());
        if let (true, Some(a)) = (same_gate, them.inside) {
            out.push(("inside", a));
        }
        if let (Some(_), Some(a)) = (self.outside, them.outside) {
            out.push(("IPv4", a));
        }
        out
    }
}

/// One peer in a device's view of the register.
#[derive(Clone, Debug)]
pub struct Peer {
    pub m: Member,
    pub online: bool,
    pub cands: Candidates,
    /// What it may start toward me, and I toward it.
    pub start_in: Ports,
    pub start_out: Ports,
    /// The admin's approval for this member, for my eyes.
    pub tag: Option<[u8; 32]>,
}

/// A device's view: the version, who I am, the family's servers, and
/// my peers.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub version: u64,
    pub me: Option<Member>,
    pub stun: Vec<SocketAddr>,
    pub relay: Option<(SocketAddr, [u8; 32])>,
    pub peers: Vec<Peer>,
}

fn member_words(m: &Member) -> String {
    format!(
        "{} {} {} {} {}",
        m.name,
        m.owner,
        m.addr,
        crate::keys::base64(&m.key),
        m.kind
    )
}

fn member_from(w: &[&str]) -> Result<Member, String> {
    if w.len() < 5 {
        return Err(format!("a member needs 5 words: {}", w.join(" ")));
    }
    Ok(Member {
        name: w[0].into(),
        owner: w[1].into(),
        addr: w[2].parse().map_err(|_| format!("'{}': address", w[2]))?,
        key: crate::keys::unbase64(w[3])?,
        kind: w[4].into(),
    })
}

impl View {
    /// The view as lines of text, the way the server sends it.
    pub fn text(&self) -> String {
        let mut s = format!("register {}\n", self.version);
        if let Some(m) = &self.me {
            s += &format!("me {}\n", member_words(m));
        }
        for a in &self.stun {
            s += &format!("stun {a}\n");
        }
        if let Some((a, k)) = &self.relay {
            s += &format!("relay {a} {}\n", crate::keys::base64(k));
        }
        for p in &self.peers {
            s += &format!(
                "peer {} {} in={} out={} tag={} {}\n",
                member_words(&p.m),
                if p.online { "online" } else { "offline" },
                p.start_in.text(),
                p.start_out.text(),
                p.tag.map_or("-".into(), |t| b64(&t)),
                p.cands.text()
            );
        }
        s
    }

    pub fn parse(text: &str) -> Result<View, String> {
        let mut v = View::default();
        for line in text.lines() {
            let w: Vec<&str> = line.split_whitespace().collect();
            match w.first().copied() {
                Some("register") => {
                    v.version = w.get(1).and_then(|n| n.parse().ok()).ok_or(
                        format!("register line without a version: {line}"),
                    )?;
                }
                Some("me") => v.me = Some(member_from(&w[1..])?),
                Some("stun") => {
                    let a = w.get(1).ok_or("stun without an address")?;
                    v.stun.push(a.parse().map_err(|_| format!("'{a}'"))?);
                }
                Some("relay") if w.len() == 3 => {
                    let a = w[1].parse().map_err(|_| format!("'{}'", w[1]))?;
                    v.relay = Some((a, crate::keys::unbase64(w[2])?));
                }
                Some("peer") if w.len() >= 10 => {
                    let m = member_from(&w[1..6])?;
                    let val = |s: &str, k: &str| -> Result<String, String> {
                        s.strip_prefix(k)
                            .map(String::from)
                            .ok_or(format!("'{s}': expected {k}"))
                    };
                    let tag = match val(w[9], "tag=")?.as_str() {
                        "-" => None,
                        t => Some(
                            unb64(t)?
                                .try_into()
                                .map_err(|_| "a tag is 32 bytes")?,
                        ),
                    };
                    v.peers.push(Peer {
                        m,
                        online: w[6] == "online",
                        start_in: Ports::parse(&val(w[7], "in=")?)?,
                        start_out: Ports::parse(&val(w[8], "out=")?)?,
                        tag,
                        cands: Candidates::parse(&w[10..])?,
                    });
                }
                Some(_) => return Err(format!("not a register line: {line}")),
                None => {}
            }
        }
        Ok(v)
    }
}

/// The key the admin and device `D` share for approvals: chapter 5's
/// key agreement, then Kdf1 with a label of its own.
pub fn approval_key(
    mine: &[u8; 32],
    theirs: &[u8; 32],
) -> Result<[u8; 32], String> {
    let shared = x25519::shared_secret(mine, theirs)
        .map_err(|_| "that public key gives an all-zero secret")?;
    Ok(kdf::kdf1(APPROVE_LABEL, &shared))
}

/// The admin's approval of member `m`, for the device that shares `key`.
pub fn approval_tag(key: &[u8; 32], m: &Member) -> [u8; 32] {
    hmac::hmac_parts(
        key,
        &[
            m.name.as_bytes(),
            b" ",
            m.owner.as_bytes(),
            b" ",
            &m.addr.octets(),
            &m.key,
        ],
    )
}

/// Does `tag` fit member `m`, checked with my private key and the
/// admin's public key? In constant time (chapter 3).
pub fn approved(
    mine: &[u8; 32],
    admin: &[u8; 32],
    m: &Member,
    tag: &[u8; 32],
) -> bool {
    match approval_key(mine, admin) {
        Ok(k) => aead::same(&approval_tag(&k, m), tag),
        Err(_) => false,
    }
}

/// The two keys of one talk with the server: (device to server, server
/// to device). Both sides compute the same pair: the static keys'
/// agreement, with both sides' fresh 32 bytes stirred into the key that
/// Kdf2 starts from, so every talk has new keys.
pub fn talk_keys(
    mine: &[u8; 32],
    theirs: &[u8; 32],
    device_fresh: &[u8; 32],
    server_fresh: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), String> {
    let shared = x25519::shared_secret(mine, theirs)
        .map_err(|_| "that public key gives an all-zero secret")?;
    let start = hmac::hmac_parts(TALK_LABEL, &[device_fresh, server_fresh]);
    Ok(kdf::kdf2(&start, &shared))
}

/// One direction of the talk: a key and a counter that is the nonce.
pub struct Sealer {
    key: [u8; 32],
    counter: u64,
}

impl Sealer {
    pub fn new(key: [u8; 32]) -> Sealer {
        Sealer { key, counter: 0 }
    }

    pub fn seal(&mut self, text: &[u8]) -> Vec<u8> {
        let n = aead::counter_nonce(self.counter);
        self.counter += 1;
        aead::seal(&self.key, &n, &[], text)
    }

    /// Messages arrive in order on TCP, so the next counter is known.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        let n = aead::counter_nonce(self.counter);
        let out = aead::open(&self.key, &n, &[], sealed)?;
        self.counter += 1;
        Ok(out)
    }
}

/// The per-peer filter: may this packet, which came from a peer, pass?
/// Yes if the peer may start it (`start_in`), or if it answers what we
/// may start toward the peer (`start_out`, ports the other way round).
pub fn filter_allows(start_in: Ports, start_out: Ports, packet: &[u8]) -> bool {
    let (proto, src, dst) = ports_of(packet);
    let fits = |p: Ports, port: Option<u16>| match p {
        Ports::None => false,
        Ports::Any => true,
        Ports::Tcp(want) => proto == 6 && port == Some(want),
    };
    fits(start_in, dst) || fits(start_out, src)
}

/// The protocol number, and the source and destination ports for TCP
/// and UDP (IPv4 only: the mesh addresses are IPv4).
pub fn ports_of(p: &[u8]) -> (u8, Option<u16>, Option<u16>) {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return (0, None, None);
    }
    let (proto, ihl) = (p[9], (p[0] & 15) as usize * 4);
    if (proto == 6 || proto == 17) && p.len() >= ihl + 4 {
        let port = |at| Some(u16::from_be_bytes([p[at], p[at + 1]]));
        return (proto, port(ihl), port(ihl + 2));
    }
    (proto, None, None)
}

/// The mesh address as a /32 for AllowedIPs.
pub fn host(a: Ipv4Addr) -> String {
    format!("{}/32", IpAddr::V4(a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::KeyPair;

    fn kp(n: u8) -> KeyPair {
        KeyPair::from_private(x25519::clamp([n; 32]))
    }

    fn m(name: &str, owner: &str, last: u8, key: [u8; 32]) -> Member {
        Member {
            name: name.into(),
            owner: owner.into(),
            addr: Ipv4Addr::new(10, 9, 0, last),
            key,
            kind: "pouch".into(),
        }
    }

    #[test]
    fn invitation_is_86_bytes_116_characters() {
        let i = Invitation {
            coord: "192.0.2.50:8443".parse().unwrap(),
            coord_key: [7; 32],
            admin_key: [9; 32],
            token: [1; 16],
        };
        let text = i.encode();
        assert_eq!(text.len(), 116);
        assert_eq!(Invitation::decode(&text).unwrap(), i);
        assert!(Invitation::decode(&text[..100]).is_err());
    }

    #[test]
    fn base64_any_length_both_ways() {
        for n in 0..10 {
            let b: Vec<u8> = (0..n).map(|i: u8| i.wrapping_mul(37)).collect();
            assert_eq!(unb64(&b64(&b)).unwrap(), b);
        }
        assert_eq!(b64(b"abc"), "YWJj");
    }

    const RULES: &str = "
group family = press-pc raghav-laptop ira-laptop revati-laptop
raghav -> family kusum-pc
ira    -> family kusum-pc
kusum  -> press-pc
revati -> press-pc ira-laptop
sudha  -> press-pc tcp/8081
";

    #[test]
    fn rules_give_sudha_only_the_photo_folder() {
        let r = Rules::parse(RULES).unwrap();
        let press = m("press-pc", "raghav", 2, [2; 32]);
        let sudha = m("sudha-phone", "sudha", 5, [5; 32]);
        let kusum = m("kusum-pc", "kusum", 3, [3; 32]);
        let revati = m("revati-laptop", "revati", 4, [4; 32]);
        let ira = m("ira-laptop", "ira", 1, [1; 32]);
        assert_eq!(r.may(&sudha, &press), Ports::Tcp(8081));
        assert_eq!(r.may(&press, &sudha), Ports::None);
        assert_eq!(r.may(&sudha, &kusum), Ports::None);
        assert_eq!(r.may(&revati, &kusum), Ports::None);
        assert_eq!(r.may(&ira, &kusum), Ports::Any);
        assert_eq!(r.may(&press, &kusum), Ports::Any);
        assert!(Rules::parse("ira press-pc").is_err());
    }

    #[test]
    fn approval_fits_only_the_right_pair_of_keys() {
        let (admin, dev, manav) = (kp(1), kp(2), kp(3));
        let sudha = m("sudha-phone", "sudha", 5, [5; 32]);
        let k = approval_key(&admin.private, &dev.public).unwrap();
        let tag = approval_tag(&k, &sudha);
        assert!(approved(&dev.private, &admin.public, &sudha, &tag));
        // Manav's key, listed under a family name: the tag does not fit
        let fake = m("sudha-phone", "sudha", 5, manav.public);
        assert!(!approved(&dev.private, &admin.public, &fake, &tag));
        // nor does a tag Manav makes with his own key
        let k2 = approval_key(&manav.private, &dev.public).unwrap();
        let t2 = approval_tag(&k2, &fake);
        assert!(!approved(&dev.private, &admin.public, &fake, &t2));
    }

    #[test]
    fn talk_keys_match_only_with_the_servers_key() {
        let (dev, tanvi, manav) = (kp(4), kp(5), kp(6));
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let d = talk_keys(&dev.private, &tanvi.public, &a, &b).unwrap();
        let t = talk_keys(&tanvi.private, &dev.public, &a, &b).unwrap();
        assert_eq!(d, t);
        let mut to_server = Sealer::new(d.0);
        let mut at_server = Sealer::new(t.0);
        let sealed = to_server.seal(b"pull 0");
        assert_eq!(at_server.open(&sealed).unwrap(), b"pull 0");
        // Manav posing as the server: his keys open nothing
        let mm = talk_keys(&manav.private, &dev.public, &a, &b).unwrap();
        let mut at_manav = Sealer::new(mm.0);
        assert!(at_manav.open(&to_server.seal(b"x")).is_err());
    }

    #[test]
    fn view_reads_back() {
        let mut v = View {
            version: 7,
            me: Some(m("ira-laptop", "ira", 1, [1; 32])),
            stun: vec!["192.0.2.50:3478".parse().unwrap()],
            relay: Some(("192.0.2.50:443".parse().unwrap(), [8; 32])),
            peers: vec![],
        };
        v.peers.push(Peer {
            m: m("press-pc", "raghav", 2, [2; 32]),
            online: true,
            cands: Candidates::parse(&[
                "v6=[2001:db8:402::10]:51820",
                "out=198.51.100.7:51820",
            ])
            .unwrap(),
            start_in: Ports::Any,
            start_out: Ports::Tcp(8081),
            tag: Some([3; 32]),
        });
        let back = View::parse(&v.text()).unwrap();
        assert_eq!(back.text(), v.text());
        assert_eq!(back.peers[0].cands.v6.unwrap().port(), 51820);
    }

    #[test]
    fn ipv6_first_then_inside_then_outside() {
        let me = Candidates::parse(&[
            "v6=[2001:db8:402::10]:51820",
            "in=192.168.1.10:51820",
            "out=198.51.100.7:51820",
        ])
        .unwrap();
        let kusum = Candidates::parse(&[
            "v6=[2001:db8:402::20]:51820",
            "in=192.168.1.20:51820",
            "out=198.51.100.7:40000",
        ])
        .unwrap();
        let words: Vec<&str> = me.order(&kusum).iter().map(|c| c.0).collect();
        assert_eq!(words, ["IPv6", "inside", "IPv4"]);
        let ira = Candidates::parse(&["out=203.0.113.20:51820"]).unwrap();
        let words: Vec<&str> = me.order(&ira).iter().map(|c| c.0).collect();
        assert_eq!(words, ["IPv4"]);
    }

    #[test]
    fn filter_lets_the_photos_in_and_the_ping_out() {
        // a TCP packet to port 8081, and a ping
        let mut tcp = vec![0u8; 40];
        tcp[0] = 0x45;
        tcp[9] = 6;
        tcp[20..22].copy_from_slice(&50000u16.to_be_bytes());
        tcp[22..24].copy_from_slice(&8081u16.to_be_bytes());
        let mut ping = vec![0u8; 28];
        ping[0] = 0x45;
        ping[9] = 1;
        // at the press, from Sudha's phone: she may start tcp/8081
        assert!(filter_allows(Ports::Tcp(8081), Ports::None, &tcp));
        assert!(!filter_allows(Ports::Tcp(8081), Ports::None, &ping));
        // at Sudha's phone, the press's answer comes from port 8081
        let mut back = tcp.clone();
        back[20..22].copy_from_slice(&8081u16.to_be_bytes());
        back[22..24].copy_from_slice(&50000u16.to_be_bytes());
        assert!(filter_allows(Ports::None, Ports::Tcp(8081), &back));
        assert!(!filter_allows(Ports::None, Ports::Tcp(8081), &tcp));
    }
}
