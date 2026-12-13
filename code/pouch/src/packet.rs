//! Chapter 1: a card inside a card. An IPv4 header (RFC 791, section 3.1)
//! and a UDP header (RFC 768), built and read by hand, so one UDP card can
//! carry a whole second card (the inner packet) from the Mac to the lab VM.
//!
//! Nothing here hides or protects anything: every byte travels as written.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

/// The IPv4 header without options: always 20 bytes (RFC 791, 3.1).
pub const IPV4_HEADER: usize = 20;
/// The UDP header: always 8 bytes (RFC 768).
pub const UDP_HEADER: usize = 8;
/// The protocol number that says "a UDP card follows" (RFC 768).
pub const PROTO_UDP: u8 = 17;
/// The starting hop count; each router lowers it by one (RFC 791, 3.1).
pub const TTL: u8 = 64;

/// What went wrong while reading an inner packet, and where.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    TooShort { got: usize, need: usize },
    NotVersion4 { byte0: u8 },
    NotUdp { protocol: u8 },
    BadLength { header_says: usize, got: usize },
    BadChecksum { header_says: u16, computed: u16 },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ParseError::TooShort { got, need } => {
                write!(f, "{got} bytes, need at least {need}")
            }
            ParseError::NotVersion4 { byte0 } => {
                write!(f, "byte 0 is {byte0:#04x}, not 0x45 (version 4)")
            }
            ParseError::NotUdp { protocol } => {
                write!(f, "byte 9 is protocol {protocol}, not 17 (UDP)")
            }
            ParseError::BadLength { header_says, got } => {
                write!(f, "bytes 2-3 say {header_says}, card has {got}")
            }
            ParseError::BadChecksum {
                header_says,
                computed,
            } => write!(
                f,
                "bytes 10-11 say {header_says:04x}, header sums to \
                 {computed:04x}"
            ),
        }
    }
}

/// An inner packet, read back: two addresses, two ports and the text.
#[derive(Debug, PartialEq, Eq)]
pub struct Inner {
    pub from: SocketAddrV4,
    pub to: SocketAddrV4,
    pub ttl: u8,
    pub checksum: u16,
    pub payload: Vec<u8>,
}

/// The header checksum (RFC 791, 3.1): add the header as 2-byte numbers,
/// fold any carry back into the bottom, then flip every bit. The sender
/// writes it with bytes 10-11 at zero; a reader sums the whole header and
/// expects 0xffff before the flip, so 0 after it.
pub fn checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in header.chunks(2) {
        let hi = u32::from(pair[0]) << 8;
        let lo = u32::from(*pair.get(1).unwrap_or(&0));
        sum += hi | lo;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an inner packet by hand: 20 bytes of IPv4 header, 8 of UDP
/// header, then the payload. Returns the whole card.
pub fn build(from: SocketAddrV4, to: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let total = IPV4_HEADER + UDP_HEADER + payload.len();
    let total16 = u16::try_from(total).expect("an inner card under 64 KiB");
    let mut p = Vec::with_capacity(total);
    p.push(0x45); // version 4, header 5 words of 4 bytes = 20 bytes
    p.push(0x00); // kind of service: nothing special
    p.extend_from_slice(&total16.to_be_bytes()); // whole card, in bytes
    p.extend_from_slice(&[0, 0, 0, 0]); // identity and pieces: one piece
    p.push(TTL); // hops left
    p.push(PROTO_UDP); // what follows the header
    p.extend_from_slice(&[0, 0]); // checksum, filled in below
    p.extend_from_slice(&from.ip().octets());
    p.extend_from_slice(&to.ip().octets());
    let sum = checksum(&p[..IPV4_HEADER]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    // The UDP header: two flat numbers, a length, and a checksum left at
    // zero, which RFC 768 reads as "the sender computed none".
    p.extend_from_slice(&from.port().to_be_bytes());
    p.extend_from_slice(&to.port().to_be_bytes());
    let udp_len = (UDP_HEADER + payload.len()) as u16;
    p.extend_from_slice(&udp_len.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

/// Read an inner packet back. Every check is about the card's shape; none
/// of them can tell who wrote it.
pub fn parse(card: &[u8]) -> Result<Inner, ParseError> {
    let need = IPV4_HEADER + UDP_HEADER;
    if card.len() < need {
        return Err(ParseError::TooShort {
            got: card.len(),
            need,
        });
    }
    if card[0] != 0x45 {
        return Err(ParseError::NotVersion4 { byte0: card[0] });
    }
    let total = usize::from(u16::from_be_bytes([card[2], card[3]]));
    if total != card.len() {
        return Err(ParseError::BadLength {
            header_says: total,
            got: card.len(),
        });
    }
    if card[9] != PROTO_UDP {
        return Err(ParseError::NotUdp { protocol: card[9] });
    }
    let header_says = u16::from_be_bytes([card[10], card[11]]);
    if checksum(&card[..IPV4_HEADER]) != 0 {
        let mut zeroed = card[..IPV4_HEADER].to_vec();
        zeroed[10..12].copy_from_slice(&[0, 0]);
        return Err(ParseError::BadChecksum {
            header_says,
            computed: checksum(&zeroed),
        });
    }
    let ip = |at: usize| {
        Ipv4Addr::new(card[at], card[at + 1], card[at + 2], card[at + 3])
    };
    let port = |at: usize| u16::from_be_bytes([card[at], card[at + 1]]);
    let udp_len = usize::from(port(24));
    if udp_len != total - IPV4_HEADER {
        return Err(ParseError::BadLength {
            header_says: udp_len,
            got: total - IPV4_HEADER,
        });
    }
    Ok(Inner {
        from: SocketAddrV4::new(ip(12), port(20)),
        to: SocketAddrV4::new(ip(16), port(22)),
        ttl: card[8],
        checksum: header_says,
        payload: card[need..].to_vec(),
    })
}

/// Bytes as hex, 16 to a line, with an offset in front (like tcpdump -X).
pub fn hex_lines(bytes: &[u8]) -> Vec<String> {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(i, row)| {
            let hex: Vec<String> =
                row.iter().map(|b| format!("{b:02x}")).collect();
            format!("{:04x}  {}", i * 16, hex.join(" "))
        })
        .collect()
}

/// The protocol number for ICMP, the "are you there?" cards (RFC 792).
pub const PROTO_ICMP: u8 = 1;

/// One line about a packet the system handed us, read from its header:
/// the version, the addresses, the size and what it carries. Chapter 2's
/// TUN device gives whole packets, IPv4 or IPv6, and this is how pouch
/// prints them. It never fails: a packet it cannot read says why.
pub fn describe(p: &[u8]) -> String {
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= IPV4_HEADER => {
            let ip = |at: usize| {
                Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3])
            };
            let ihl = usize::from(p[0] & 0x0f) * 4;
            // Bytes 6-7: where this piece starts in a card that was cut,
            // in steps of 8 bytes (RFC 791, 3.1). Not 0: a later piece.
            let at = usize::from(u16::from_be_bytes([p[6], p[7]]) & 0x1fff) * 8;
            let what = match (p[9], p.get(ihl)) {
                _ if at > 0 => {
                    format!("a piece from byte {at} of a cut packet")
                }
                (PROTO_ICMP, Some(8)) => "ICMP echo request (ping)".into(),
                (PROTO_ICMP, Some(0)) => "ICMP echo reply".into(),
                (PROTO_ICMP, Some(t)) => format!("ICMP type {t}"),
                (PROTO_UDP, _) if p.len() >= ihl + 4 => {
                    let port =
                        |at: usize| u16::from_be_bytes([p[at], p[at + 1]]);
                    format!("UDP port {} to {}", port(ihl), port(ihl + 2))
                }
                (n, _) => format!("protocol {n}"),
            };
            format!(
                "IPv4 {} to {}, {} bytes, hops left {}, {what}",
                ip(12),
                ip(16),
                p.len(),
                p[8]
            )
        }
        Some(6) if p.len() >= 40 => {
            let ip = |at: usize| {
                let b: [u8; 16] = p[at..at + 16].try_into().expect("16 bytes");
                std::net::Ipv6Addr::from(b)
            };
            let what = match (p[6], p.get(40)) {
                (58, Some(t)) => format!("ICMPv6 type {t}"),
                (n, _) => format!("next header {n}"),
            };
            format!("IPv6 {} to {}, {} bytes, {what}", ip(8), ip(24), p.len())
        }
        Some(v) => {
            format!("not an IP packet: first byte {:#04x}, version {v}", p[0])
        }
        None => "an empty packet".into(),
    }
}

/// Redo an IPv4 packet's sums after changing a byte, as anyone on the path
/// can: the header's checksum (bytes 10-11) and, for ICMP, the ICMP
/// checksum, which is the same recipe over the ICMP part (RFC 792).
pub fn redo_sums(p: &mut [u8]) {
    if p.len() < IPV4_HEADER || p[0] >> 4 != 4 {
        return;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    p[10..12].copy_from_slice(&[0, 0]);
    let sum = checksum(&p[..ihl]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    if p[9] == PROTO_ICMP && p.len() >= ihl + 4 {
        p[ihl + 2..ihl + 4].copy_from_slice(&[0, 0]);
        let sum = checksum(&p[ihl..]);
        p[ihl + 2..ihl + 4].copy_from_slice(&sum.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ira() -> SocketAddrV4 {
        "10.9.0.1:40000".parse().unwrap()
    }
    fn press() -> SocketAddrV4 {
        "10.9.0.2:9000".parse().unwrap()
    }

    // The chapter's card, byte for byte (section 1.5, byhand.py).
    #[test]
    fn the_chapter_card() {
        let card = build(ira(), press(), b"send revati-v3.pdf");
        assert_eq!(card.len(), 46);
        assert_eq!(
            card[..28],
            [
                0x45, 0x00, 0x00, 0x2e, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
                0x66, 0xab, 0x0a, 0x09, 0x00, 0x01, 0x0a, 0x09, 0x00, 0x02,
                0x9c, 0x40, 0x23, 0x28, 0x00, 0x1a, 0x00, 0x00,
            ]
        );
        let inner = parse(&card).unwrap();
        assert_eq!((inner.from, inner.to), (ira(), press()));
        assert_eq!(inner.payload, b"send revati-v3.pdf");
    }

    // A reader's check: the whole header, checksum included, sums to 0.
    #[test]
    fn checksum_of_a_good_header_is_zero() {
        let card = build(ira(), press(), b"hello");
        assert_eq!(checksum(&card[..IPV4_HEADER]), 0);
    }

    #[test]
    fn a_smudged_header_is_refused() {
        let mut card = build(ira(), press(), b"hello");
        card[15] = 0x09; // from 10.9.0.1 to 10.9.0.9, checksum not redone
        assert!(matches!(parse(&card), Err(ParseError::BadChecksum { .. })));
    }

    // The point of the chapter's wall: anyone who redoes the sum passes.
    #[test]
    fn a_forged_card_with_its_sum_redone_is_accepted() {
        let real = build(ira(), press(), b"send revati-v3.pdf");
        let forged = build(ira(), press(), b"print 500 of revati-v3");
        assert_eq!(real[12..16], forged[12..16]);
        assert_eq!(parse(&forged).unwrap().from, ira());
    }

    #[test]
    fn shapes_that_are_refused() {
        assert_eq!(
            parse(b"Is it ready?"),
            Err(ParseError::TooShort { got: 12, need: 28 })
        );
        let mut card = build(ira(), press(), b"hi");
        card[0] = 0x60;
        assert_eq!(parse(&card), Err(ParseError::NotVersion4 { byte0: 0x60 }));
        let card = build(ira(), press(), b"hi");
        assert!(matches!(
            parse(&card[..card.len() - 1]),
            Err(ParseError::BadLength { .. })
        ));
    }

    // Chapter 2: the ping the VM's TUN gave us (results/raw/ch02-vm-show.txt
    // has the run; these are the probe's bytes, the same shape).
    const PING: [u8; 84] = {
        let mut p = [0u8; 84];
        let head = [
            0x45, 0x00, 0x00, 0x54, 0x97, 0x3a, 0x40, 0x00, 0x40, 0x01, 0x8f,
            0x5c, 0x0a, 0x08, 0x00, 0x01, 0x0a, 0x08, 0x00, 0x02, 0x08, 0x00,
            0x04, 0x6c, 0x3f, 0xb0, 0x00, 0x01, 0x2d, 0x23, 0x1e, 0x6b, 0x00,
            0x00, 0x00, 0x00, 0x9f, 0x81, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut i = 0;
        while i < 84 {
            p[i] = if i < head.len() {
                head[i]
            } else {
                (i - 28) as u8
            };
            i += 1;
        }
        p
    };

    #[test]
    fn a_real_ping_is_described() {
        assert_eq!(
            describe(&PING),
            "IPv4 10.8.0.1 to 10.8.0.2, 84 bytes, hops left 64, \
             ICMP echo request (ping)"
        );
        assert_eq!(checksum(&PING[..20]), 0);
        assert_eq!(checksum(&PING[20..]), 0);
        assert!(describe(&[0, 0, 8, 0, 0x45]).starts_with("not an IP"));
    }

    #[test]
    fn a_changed_byte_with_its_sums_redone_adds_up() {
        let mut p = PING;
        p[44] = 0x4d;
        assert_ne!(checksum(&p[20..]), 0);
        redo_sums(&mut p);
        assert_eq!(checksum(&p[..20]), 0);
        assert_eq!(checksum(&p[20..]), 0);
    }

    #[test]
    fn hex_lines_look_like_tcpdump() {
        let lines = hex_lines(&[0x45; 18]);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1], "0010  45 45");
    }
}
