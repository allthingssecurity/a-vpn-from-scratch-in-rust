//! Chapter 11: STUN (RFC 8489), only the one question pouch needs: "what
//! address and port did my letter arrive from?" A Binding request (20
//! bytes of header, plus FINGERPRINT) and its success response (the
//! header, XOR-MAPPED-ADDRESS and FINGERPRINT). No passwords: RFC 8489,
//! section 6, says a STUN server on the public internet answering this
//! question "would have no authentication". So MESSAGE-INTEGRITY (an
//! HMAC-SHA1 with a password) is read past, never checked.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// RFC 8489, 5: "the fixed value 0x2112A442 in network byte order".
pub const MAGIC: u32 = 0x2112_A442;
pub const HEADER_LEN: usize = 20;
/// RFC 8489, 5: class and method packed into 14 bits.
pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_RESPONSE: u16 = 0x0101;
/// RFC 8489, 14 and 18.3: the attribute types pouch reads.
pub const MAPPED_ADDRESS: u16 = 0x0001;
pub const XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const FINGERPRINT: u16 = 0x8028;
/// RFC 8489, 14.7: the CRC-32 is XORed with these four bytes, "STUN".
pub const FINGERPRINT_XOR: u32 = 0x5354_554e;

/// CRC-32 as RFC 8489, 14.7 asks (ITU V.42, the same as zip and PNG):
/// the bits of each byte go in lowest first, so the divisor is written
/// backwards, 0xEDB88320. One bit at a time: slow, and easy to follow.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            // the lowest bit falls out; if it was 1, subtract (XOR)
            // the divisor
            let one = crc & 1;
            crc >>= 1;
            if one == 1 {
                crc ^= 0xEDB8_8320;
            }
        }
    }
    !crc
}

/// The 20-byte header: type, length of what follows, cookie, ID.
fn header(kind: u16, id: &[u8; 12]) -> Vec<u8> {
    let mut m = Vec::with_capacity(64);
    m.extend_from_slice(&kind.to_be_bytes());
    m.extend_from_slice(&[0, 0]); // the length, filled in as we go
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(id);
    m
}

/// Add one attribute: type, length, value, padded to 4 bytes with zeros.
fn push(m: &mut Vec<u8>, kind: u16, value: &[u8]) {
    m.extend_from_slice(&kind.to_be_bytes());
    m.extend_from_slice(&(value.len() as u16).to_be_bytes());
    m.extend_from_slice(value);
    m.resize(m.len().div_ceil(4) * 4, 0);
    let len = (m.len() - HEADER_LEN) as u16;
    m[2..4].copy_from_slice(&len.to_be_bytes());
}

/// FINGERPRINT goes last. The header's length already counts its 8
/// bytes when the CRC is taken over everything before it (RFC 8489, 14.7).
fn push_fingerprint(m: &mut Vec<u8>) {
    let len = (m.len() + 8 - HEADER_LEN) as u16;
    m[2..4].copy_from_slice(&len.to_be_bytes());
    let fp = crc32(m) ^ FINGERPRINT_XOR;
    push(m, FINGERPRINT, &fp.to_be_bytes());
}

/// Ira's or Raghav's question: 28 bytes, the header and FINGERPRINT.
pub fn request(id: &[u8; 12]) -> Vec<u8> {
    let mut m = header(BINDING_REQUEST, id);
    push_fingerprint(&mut m);
    m
}

/// The server's answer: the address and port the request came from,
/// XORed with the cookie (and for IPv6 the ID too), then FINGERPRINT.
/// 40 bytes for IPv4, 52 for IPv6.
pub fn response(id: &[u8; 12], seen: SocketAddr) -> Vec<u8> {
    let mut m = header(BINDING_RESPONSE, id);
    push(&mut m, XOR_MAPPED_ADDRESS, &xor_address(seen, id));
    push_fingerprint(&mut m);
    m
}

/// The cookie and the transaction ID side by side: the 16 bytes an IPv6
/// address is XORed with (an IPv4 address uses the first 4).
fn mask(id: &[u8; 12]) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[..4].copy_from_slice(&MAGIC.to_be_bytes());
    k[4..].copy_from_slice(id);
    k
}

/// XOR-MAPPED-ADDRESS's value (RFC 8489, 14.2): a zero byte, the family
/// (1 or 2), the port XOR 0x2112, the address XOR the mask.
pub fn xor_address(seen: SocketAddr, id: &[u8; 12]) -> Vec<u8> {
    let k = mask(id);
    let port = seen.port() ^ (MAGIC >> 16) as u16;
    let (family, ip) = match seen.ip() {
        IpAddr::V4(a) => (1u8, a.octets().to_vec()),
        IpAddr::V6(a) => (2u8, a.octets().to_vec()),
    };
    let mut v = vec![0, family];
    v.extend_from_slice(&port.to_be_bytes());
    v.extend(ip.iter().zip(k).map(|(b, k)| b ^ k));
    v
}

/// The same XOR again turns the value back into an address and port.
pub fn read_xor_address(v: &[u8], id: &[u8; 12]) -> Result<SocketAddr, String> {
    let k = mask(id);
    let want = match v.get(1) {
        Some(1) => 8,
        Some(2) => 20,
        Some(f) => return Err(format!("XOR-MAPPED-ADDRESS: family {f}")),
        None => return Err("XOR-MAPPED-ADDRESS: empty".into()),
    };
    if v.len() != want {
        let n = v.len();
        return Err(format!("XOR-MAPPED-ADDRESS: {n} bytes, not {want}"));
    }
    let port = u16::from_be_bytes([v[2], v[3]]) ^ (MAGIC >> 16) as u16;
    let mut ip = [0u8; 16];
    for (i, b) in v[4..].iter().enumerate() {
        ip[i] = b ^ k[i];
    }
    let ip: IpAddr = if want == 8 {
        Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).into()
    } else {
        Ipv6Addr::from(ip).into()
    };
    Ok(SocketAddr::new(ip, port))
}

/// A question from an older client (RFC 3489, "classic STUN"): a Binding
/// request whose bytes 4 to 19 are all ID, with no magic cookie. Its 16
/// bytes of ID, or None if `m` is not one.
pub fn classic_request(m: &[u8]) -> Option<[u8; 16]> {
    let len = u16::from_be_bytes([*m.get(2)?, *m.get(3)?]) as usize;
    let kind = u16::from_be_bytes([m[0], m[1]]);
    if kind != BINDING_REQUEST || HEADER_LEN + len != m.len() {
        return None;
    }
    m[4..20].try_into().ok()
}

/// The answer an older client understands (RFC 5389, 12.2, which RFC
/// 8489, 12 asks a stand-alone server to keep): the address in the clear,
/// MAPPED-ADDRESS, because such a client has never heard of the XOR.
pub fn classic_response(id: &[u8; 16], seen: SocketAddr) -> Vec<u8> {
    let mut m = BINDING_RESPONSE.to_be_bytes().to_vec();
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(id);
    let mut v = vec![0, 1];
    v.extend_from_slice(&seen.port().to_be_bytes());
    match seen.ip() {
        IpAddr::V4(a) => v.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => {
            v[1] = 2;
            v.extend_from_slice(&a.octets());
        }
    }
    push(&mut m, MAPPED_ADDRESS, &v);
    m
}

/// A STUN message, read: its type, ID and attributes in order.
#[derive(Debug)]
pub struct Message {
    pub kind: u16,
    pub id: [u8; 12],
    pub attributes: Vec<(u16, Vec<u8>)>,
    /// Some(true) if a FINGERPRINT was there and fitted.
    pub fingerprint: Option<bool>,
}

/// Read a STUN message, or say what is wrong and where. Never panics.
pub fn parse(m: &[u8]) -> Result<Message, String> {
    if m.len() < HEADER_LEN {
        return Err(format!("{} bytes: shorter than a header", m.len()));
    }
    let kind = u16::from_be_bytes([m[0], m[1]]);
    let len = u16::from_be_bytes([m[2], m[3]]) as usize;
    if kind & 0xC000 != 0 {
        return Err(format!("type {kind:#06x}: top two bits not 00"));
    }
    if m[4..8] != MAGIC.to_be_bytes() {
        return Err("bytes 4 to 7 are not the magic cookie".into());
    }
    if !len.is_multiple_of(4) || HEADER_LEN + len != m.len() {
        return Err(format!("length {len} for {} bytes", m.len()));
    }
    let mut id = [0u8; 12];
    id.copy_from_slice(&m[8..20]);
    let (mut attributes, mut fingerprint) = (vec![], None);
    let mut at = HEADER_LEN;
    while at < m.len() {
        if fingerprint.is_some() {
            return Err(format!("byte {at}: something after FINGERPRINT"));
        }
        if at + 4 > m.len() {
            return Err(format!("byte {at}: a cut attribute header"));
        }
        let t = u16::from_be_bytes([m[at], m[at + 1]]);
        let n = u16::from_be_bytes([m[at + 2], m[at + 3]]) as usize;
        let end = at + 4 + n;
        if end > m.len() {
            return Err(format!("byte {at}: attribute {t:#06x} runs over"));
        }
        let value = m[at + 4..end].to_vec();
        if t == FINGERPRINT {
            let want = crc32(&m[..at]) ^ FINGERPRINT_XOR;
            fingerprint = Some(value == want.to_be_bytes());
        }
        attributes.push((t, value));
        at = end.div_ceil(4) * 4; // padding: any bytes, ignored
    }
    Ok(Message {
        kind,
        id,
        attributes,
        fingerprint,
    })
}

/// The address a success response reports, if its FINGERPRINT fits.
pub fn mapped(msg: &Message) -> Result<SocketAddr, String> {
    if msg.kind != BINDING_RESPONSE {
        return Err(format!("type {:#06x}, not a Binding answer", msg.kind));
    }
    if msg.fingerprint == Some(false) {
        return Err("FINGERPRINT does not fit".into());
    }
    let (_, v) = msg
        .attributes
        .iter()
        .find(|(t, _)| *t == XOR_MAPPED_ADDRESS)
        .ok_or("no XOR-MAPPED-ADDRESS")?;
    read_xor_address(v, &msg.id)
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

    const ID: &str = "b7e7a701 bc34d686 fa87dfae";

    // RFC 5769, 2.1: a request carrying SOFTWARE, PRIORITY,
    // ICE-CONTROLLED, USERNAME (padded with spaces, not zeros),
    // MESSAGE-INTEGRITY (not checked) and FINGERPRINT e57a3bcf.
    const RFC5769_REQUEST: &str = "000100582112a442b7e7a701bc34d686fa87dfae
        802200105354554e20746573742063 6c69656e74 002400046e0001ff
        80290008932ff9b151263b36 000600096576746a3a68367659202020
        000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2
        80280004e57a3bcf";

    // RFC 5769, 2.2: the IPv4 answer, 192.0.2.1 port 32853.
    const RFC5769_IPV4: &str = "0101003c2112a442b7e7a701bc34d686fa87dfae
        8022000b7465737420766563746f7220
        002000080001a147e112a643
        000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7
        80280004c07d4c96";

    // RFC 5769, 2.3: the IPv6 answer, 2001:db8:1234:5678:11:2233:4455:6677
    // port 32853.
    const RFC5769_IPV6: &str = "010100482112a442b7e7a701bc34d686fa87dfae
        8022000b7465737420766563746f7220
        002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9
        00080014a382954e4be67bf11784c97c8292c275bfe3ed41
        80280004c8fb0b4c";

    #[test]
    fn crc32_check_value() {
        // the CRC-32 everyone checks first: "123456789" gives cbf43926
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(FINGERPRINT_XOR.to_be_bytes(), *b"STUN");
    }

    #[test]
    fn rfc5769_request_fingerprint() {
        let m = parse(&hex(RFC5769_REQUEST)).unwrap();
        assert_eq!(m.kind, BINDING_REQUEST);
        assert_eq!(m.attributes.len(), 6);
        assert_eq!(m.fingerprint, Some(true));
    }

    #[test]
    fn rfc5769_ipv4_response() {
        let m = parse(&hex(RFC5769_IPV4)).unwrap();
        assert_eq!(m.id.to_vec(), hex(ID));
        assert_eq!(m.fingerprint, Some(true));
        assert_eq!(mapped(&m).unwrap(), "192.0.2.1:32853".parse().unwrap());
    }

    #[test]
    fn rfc5769_ipv6_response() {
        let m = parse(&hex(RFC5769_IPV6)).unwrap();
        assert_eq!(m.fingerprint, Some(true));
        let want = "[2001:db8:1234:5678:11:2233:4455:6677]:32853";
        assert_eq!(mapped(&m).unwrap(), want.parse().unwrap());
    }

    #[test]
    fn rfc5769_xor_address_both_ways() {
        let id: [u8; 12] = hex(ID).try_into().unwrap();
        let v4 = xor_address("192.0.2.1:32853".parse().unwrap(), &id);
        assert_eq!(v4, hex("0001a147 e112a643"));
        let a = "[2001:db8:1234:5678:11:2233:4455:6677]:32853";
        let v6 = xor_address(a.parse().unwrap(), &id);
        assert_eq!(v6, hex("0002a147 0113a9fa a5d3f179 bc25f4b5 bed2b9d9"));
    }

    #[test]
    fn one_changed_byte_breaks_the_fingerprint() {
        let mut b = hex(RFC5769_IPV4);
        b[29] ^= 1; // one bit of the XORed address
        let m = parse(&b).unwrap();
        assert_eq!(m.fingerprint, Some(false));
        assert!(mapped(&m).is_err());
    }

    #[test]
    fn our_sizes_and_a_round_trip() {
        let id = [7u8; 12];
        let q = request(&id);
        assert_eq!(q.len(), 28);
        let m = parse(&q).unwrap();
        assert_eq!((m.kind, m.fingerprint), (BINDING_REQUEST, Some(true)));
        let seen: SocketAddr = "198.51.100.7:51820".parse().unwrap();
        let a = response(&id, seen);
        assert_eq!(a.len(), 40);
        assert_eq!(mapped(&parse(&a).unwrap()).unwrap(), seen);
        let six: SocketAddr = "[2001:db8::7]:51820".parse().unwrap();
        assert_eq!(response(&id, six).len(), 52);
    }

    #[test]
    fn an_older_client_gets_the_address_in_the_clear() {
        let mut q = vec![0, 1, 0, 0];
        q.extend_from_slice(&[9u8; 16]); // ID, no cookie
        assert!(parse(&q).is_err());
        let id = classic_request(&q).unwrap();
        let seen: SocketAddr = "198.51.100.7:51820".parse().unwrap();
        let a = classic_response(&id, seen);
        assert_eq!(a.len(), 32);
        assert_eq!(a[24..32], hex("0001ca6c c6336407")[..]);
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        let good = hex(RFC5769_IPV4);
        for n in 0..good.len() {
            let _ = parse(&good[..n]); // every cut: an error, no panic
        }
        assert!(parse(&[0u8; 19]).is_err());
        let mut b = good.clone();
        b[4] = 0; // not the cookie
        assert!(parse(&b).is_err());
        let mut b = good;
        b[0] = 0x81; // top bits 10
        assert!(parse(&b).is_err());
        // a WireGuard keepalive's 32 bytes are not STUN
        let mut k = vec![4u8, 0, 0, 0];
        k.resize(32, 0);
        assert!(parse(&k).is_err());
    }
}
