//! Chapter 9: cryptokey routing. Each peer's public key owns a list of
//! address prefixes, its AllowedIPs. Going out, the longest prefix that
//! holds a packet's destination picks the peer whose keys seal it. Coming
//! in, the longest prefix that holds the opened packet's source must name
//! the same peer whose keys opened it, or the packet is dropped (the
//! whitepaper, section 2).
//!
//! A plain list, searched from end to end: fine for a family. The kernel
//! keeps the same table as a radix trie (the whitepaper, section 7.4).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// "Every address that starts with these `len` bits": 10.9.0.0/24.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

/// An address as one number, and how many bits it has (32 or 128).
fn number(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

/// Keep the first `len` of `bits` bits of `n`, zero the rest.
fn keep(n: u128, len: u8, bits: u8) -> u128 {
    if len == 0 {
        return 0;
    }
    let drop = u32::from(bits - len);
    (n >> drop) << drop
}

impl Prefix {
    /// "10.9.0.0/24", or a bare address (a /32 or a /128). The bits past
    /// the prefix are set to zero, as `wg` does: 10.9.0.7/24 is 10.9.0.0/24.
    pub fn parse(s: &str) -> Result<Prefix, String> {
        let s = s.trim();
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr =
            a.parse().map_err(|_| format!("'{s}': not an IP address"))?;
        let bits = number(addr).1;
        let len = match l {
            None => bits,
            Some(l) => match l.parse::<u8>() {
                Ok(n) if n <= bits => n,
                _ => return Err(format!("'{s}': /{l} is not 0 to {bits}")),
            },
        };
        let n = keep(number(addr).0, len, bits);
        let addr = match addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(n as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(n)),
        };
        Ok(Prefix { addr, len })
    }

    /// Does this prefix hold `ip`? Same version, and the same first `len`
    /// bits.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ((p, bits), (n, nbits)) = (number(self.addr), number(ip));
        bits == nbits && keep(n, self.len, bits) == p
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// The table: prefixes, each owned by one peer (an index into the list
/// of peers).
#[derive(Default, Debug)]
pub struct Table {
    rows: Vec<(Prefix, usize)>,
}

impl Table {
    /// `peer` now owns `p`. A prefix has one owner: given again, it moves
    /// to the newer peer, as with `wg set`.
    pub fn insert(&mut self, p: Prefix, peer: usize) {
        self.rows.retain(|(q, _)| *q != p);
        self.rows.push((p, peer));
    }

    /// Longest prefix match: of all the prefixes that hold `ip`, the one
    /// with the most bits decides.
    pub fn lookup(&self, ip: IpAddr) -> Option<usize> {
        self.rows
            .iter()
            .filter(|(p, _)| p.contains(ip))
            .max_by_key(|(p, _)| p.len)
            .map(|&(_, peer)| peer)
    }

    pub fn rows(&self) -> &[(Prefix, usize)] {
        &self.rows
    }
}

/// The source address of an IP packet: bytes 12-15 (IPv4) or 8-23 (IPv6).
pub fn source(packet: &[u8]) -> Option<IpAddr> {
    address(packet, 12, 8)
}

/// The destination address: bytes 16-19 (IPv4) or 24-39 (IPv6).
pub fn destination(packet: &[u8]) -> Option<IpAddr> {
    address(packet, 16, 24)
}

fn address(p: &[u8], at4: usize, at6: usize) -> Option<IpAddr> {
    match p.first()? >> 4 {
        4 => {
            let b: [u8; 4] = p.get(at4..at4 + 4)?.try_into().ok()?;
            Some(IpAddr::from(b))
        }
        6 => {
            let b: [u8; 16] = p.get(at6..at6 + 16)?.try_into().ok()?;
            Some(IpAddr::from(b))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn p(s: &str) -> Prefix {
        Prefix::parse(s).unwrap()
    }

    /// Chapter 9's tiny table: Raghav owns the home street, Manav one
    /// house on it, and "everything else" goes to Raghav too.
    fn family() -> Table {
        let mut t = Table::default();
        t.insert(p("10.9.0.0/24"), 0);
        t.insert(p("10.9.0.3/32"), 1);
        t
    }

    #[test]
    fn longest_prefix_wins() {
        let t = family();
        assert_eq!(t.lookup(ip("10.9.0.2")), Some(0));
        assert_eq!(t.lookup(ip("10.9.0.3")), Some(1));
        assert_eq!(t.lookup(ip("10.9.1.3")), None);
        assert_eq!(t.lookup(ip("198.51.100.80")), None);
    }

    #[test]
    fn everything_prefix_catches_the_rest() {
        let mut t = family();
        t.insert(p("0.0.0.0/0"), 0);
        assert_eq!(t.lookup(ip("198.51.100.80")), Some(0));
        assert_eq!(t.lookup(ip("10.9.0.3")), Some(1));
        // an IPv4 prefix never holds an IPv6 address
        assert_eq!(t.lookup(ip("2001:db8::1")), None);
        t.insert(p("::/0"), 0);
        assert_eq!(t.lookup(ip("2001:db8::1")), Some(0));
    }

    #[test]
    fn a_prefix_has_one_owner() {
        let mut t = family();
        t.insert(p("0.0.0.0/0"), 0);
        t.insert(p("0.0.0.0/0"), 1);
        assert_eq!(t.lookup(ip("198.51.100.80")), Some(1));
        assert_eq!(t.rows().len(), 3);
    }

    #[test]
    fn parse_zeroes_the_host_bits() {
        assert_eq!(p("10.9.0.7/24").to_string(), "10.9.0.0/24");
        assert_eq!(p("10.9.0.2").to_string(), "10.9.0.2/32");
        assert_eq!(p("0.0.0.0/0").to_string(), "0.0.0.0/0");
        assert_eq!(p("2001:db8::1/32").to_string(), "2001:db8::/32");
        assert!(Prefix::parse("10.9.0.0/33").is_err());
        assert!(Prefix::parse("10.9.0/24").is_err());
    }

    #[test]
    fn source_and_destination_of_a_packet() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[12..16].copy_from_slice(&[10, 9, 0, 2]);
        v4[16..20].copy_from_slice(&[10, 9, 0, 1]);
        assert_eq!(source(&v4), Some(ip("10.9.0.2")));
        assert_eq!(destination(&v4), Some(ip("10.9.0.1")));
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[8..24].copy_from_slice(&ip6("2001:db8::2"));
        assert_eq!(source(&v6), Some(ip("2001:db8::2")));
        assert_eq!(source(&[0x45, 0, 0]), None);
    }

    fn ip6(s: &str) -> [u8; 16] {
        s.parse::<Ipv6Addr>().unwrap().octets()
    }
}
