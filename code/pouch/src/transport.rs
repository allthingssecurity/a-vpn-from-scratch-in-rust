//! Chapter 6: the everyday letters after the handshake, the whitepaper's
//! transport data message (5.4.6). Type 4, three zero bytes, the receiver
//! index (whose docket this letter belongs to), an 8-byte counter, then
//! the packet padded with zeros to a multiple of 16 and sealed under the
//! handshake's sending key, with the counter as the nonce. 16 bytes in the
//! open, 16 of seal: 32 bytes on top of the padded packet.
//!
//! Learning code: not audited, never for real secrets.

use crate::aead;

pub const TRANSPORT: u8 = 4;
/// type 1, reserved 3, receiver index 4, counter 8
pub const HEADER_LEN: usize = 16;
/// What a letter adds to the padded packet: the header and the seal.
pub const OVERHEAD: usize = HEADER_LEN + aead::TAG_LEN; // 32
/// The kernel's MESSAGE_PADDING_MULTIPLE, wireguard-go's PaddingMultiple.
pub const PADDING_MULTIPLE: usize = 16;
/// The whitepaper's limit on letters under one key (6.1, the same in
/// wireguard-go's constants.go): 2^64 - 2^13 - 1. A counter at or past it
/// is never sent and never accepted, so the counter cannot run out.
pub const COUNTER_LIMIT: u64 = u64::MAX - (1 << 13);

/// The size a packet of `len` bytes is sealed at: rounded up to a
/// multiple of 16, but never past the tunnel's MTU (the whitepaper,
/// 5.4.6: the padding "should never increase the UDP packet size beyond
/// the maximum transmission unit length").
pub fn padded_len(len: usize, mtu: usize) -> usize {
    let up = len.div_ceil(PADDING_MULTIPLE) * PADDING_MULTIPLE;
    up.min(mtu.max(len))
}

/// Seal one packet as a transport letter for the peer whose docket number
/// is `receiver`. An empty packet makes the 32-byte empty letter.
pub fn seal(
    key: &[u8; 32],
    receiver: u32,
    counter: u64,
    packet: &[u8],
    mtu: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    seal_into(key, receiver, counter, packet, mtu, &mut out)?;
    Ok(out)
}

/// Chapter 10: the same letter, written into `out`, a buffer kept from
/// one letter to the next: the header, the packet copied in once and
/// padded, sealed where it lies, then the tag. Once `out` has grown to
/// the biggest letter, sealing allocates nothing.
pub fn seal_into(
    key: &[u8; 32],
    receiver: u32,
    counter: u64,
    packet: &[u8],
    mtu: usize,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if counter >= COUNTER_LIMIT {
        return Err("this key has sealed all the letters it may".into());
    }
    let padded = padded_len(packet.len(), mtu);
    out.clear();
    out.resize(HEADER_LEN, 0);
    out[0] = TRANSPORT; // bytes 1-3 stay zero
    out[4..8].copy_from_slice(&receiver.to_le_bytes());
    out[8..16].copy_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(packet);
    out.resize(HEADER_LEN + padded, 0);
    let nonce = aead::counter_nonce(counter); // 4 zeros, then the counter
    let tag = aead::seal_in_place(key, &nonce, &[], &mut out[HEADER_LEN..]);
    out.extend_from_slice(&tag);
    Ok(())
}

/// The open part of a transport letter: whose docket, and which counter.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Outside {
    pub receiver: u32,
    pub counter: u64,
}

/// Read the 16 open bytes. Cheap: nothing is opened yet.
pub fn outside(msg: &[u8]) -> Result<Outside, String> {
    if msg.len() < OVERHEAD || !crate::messages::is_type(msg, TRANSPORT) {
        return Err(format!(
            "not a type-4 letter of at least {OVERHEAD} bytes ({} bytes)",
            msg.len()
        ));
    }
    let le = |r: std::ops::Range<usize>| -> u64 {
        msg[r]
            .iter()
            .rev()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
    };
    Ok(Outside {
        receiver: le(4..8) as u32,
        counter: le(8..16),
    })
}

/// Open a transport letter: the padded packet inside, if the seal fits.
/// The counter is not judged here; the replay window does that, after
/// the seal has proved the counter is the sender's.
pub fn open(key: &[u8; 32], msg: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = msg.to_vec();
    let n = open_in_place(key, &mut buf)?.len();
    buf.drain(..HEADER_LEN);
    buf.truncate(n);
    Ok(buf)
}

/// Chapter 10: open the letter where it lies, in the buffer it was
/// received into; the padded packet is the slice returned.
pub fn open_in_place<'a>(
    key: &[u8; 32],
    msg: &'a mut [u8],
) -> Result<&'a [u8], String> {
    let o = outside(msg)?;
    if o.counter >= COUNTER_LIMIT {
        return Err(format!("counter {} is past the limit", o.counter));
    }
    let nonce = aead::counter_nonce(o.counter);
    let sealed = &mut msg[HEADER_LEN..];
    let n = aead::open_in_place(key, &nonce, &[], sealed)?;
    Ok(&sealed[..n])
}

/// The packet without its padding: an IPv4 packet says its own length in
/// bytes 2-3, an IPv6 packet its payload's in bytes 4-5 (plus its 40-byte
/// header). Empty means the empty letter; anything else is refused.
pub fn unpad(padded: &[u8]) -> Result<&[u8], String> {
    if padded.is_empty() {
        return Ok(padded);
    }
    let be16 = |at: usize| -> Option<usize> {
        Some(
            usize::from(*padded.get(at)?) << 8
                | usize::from(*padded.get(at + 1)?),
        )
    };
    let len = match padded[0] >> 4 {
        4 => be16(2),
        6 => be16(4).map(|n| n + 40),
        v => return Err(format!("version {v}: not an IP packet")),
    };
    match len {
        Some(n) if n <= padded.len() => Ok(&padded[..n]),
        _ => Err("the packet's own length does not fit the letter".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ping of `len` bytes: version 4, total length written in.
    fn packet(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p
    }

    #[test]
    fn sizes() {
        assert_eq!(OVERHEAD, 32);
        assert_eq!(padded_len(84, 1440), 96);
        assert_eq!(padded_len(0, 1440), 0);
        assert_eq!(padded_len(1, 1440), 16);
        assert_eq!(padded_len(96, 1440), 96);
        assert_eq!(padded_len(1440, 1440), 1440);
        // the cap: an MTU that is not a multiple of 16
        assert_eq!(padded_len(1418, 1420), 1420);
        let k = [7u8; 32];
        assert_eq!(seal(&k, 1, 0, &packet(84), 1440).unwrap().len(), 128);
        assert_eq!(seal(&k, 1, 0, &[], 1440).unwrap().len(), 32);
    }

    #[test]
    fn round_trip_and_tamper() {
        let k = [7u8; 32];
        let p = packet(84);
        let mut m = seal(&k, 0xb8c3_3afd, 5, &p, 1440).unwrap();
        let o = outside(&m).unwrap();
        assert_eq!((o.receiver, o.counter), (0xb8c3_3afd, 5));
        assert_eq!(&m[4..8], &[0xfd, 0x3a, 0xc3, 0xb8]);
        let padded = open(&k, &m).unwrap();
        assert_eq!(padded.len(), 96);
        assert_eq!(unpad(&padded).unwrap(), &p[..]);
        m[8] = 6; // Manav changes the counter in the open
        assert!(open(&k, &m).is_err());
    }

    // Chapter 10: one buffer, reused, gives the same letters.
    #[test]
    fn seal_into_reuses_one_buffer() {
        let k = [7u8; 32];
        let mut out = Vec::new();
        for (counter, len) in [(0, 84), (1, 1420), (2, 0), (3, 84)] {
            let p = if len == 0 { Vec::new() } else { packet(len) };
            seal_into(&k, 9, counter, &p, 1420, &mut out).unwrap();
            assert_eq!(out, seal(&k, 9, counter, &p, 1420).unwrap());
            let mut m = out.clone();
            let inside = open_in_place(&k, &mut m).unwrap();
            assert_eq!(unpad(inside).unwrap(), &p[..]);
        }
    }

    #[test]
    fn the_limit() {
        let k = [7u8; 32];
        assert!(seal(&k, 1, COUNTER_LIMIT - 1, &[], 1440).is_ok());
        assert!(seal(&k, 1, COUNTER_LIMIT, &[], 1440).is_err());
        assert_eq!(COUNTER_LIMIT, u64::MAX - 8192);
    }

    #[test]
    fn unpad_refuses_nonsense() {
        assert!(unpad(&[0x45, 0, 0, 200, 0]).is_err());
        assert!(unpad(&[0x15; 20]).is_err());
        assert_eq!(unpad(&[]).unwrap(), &[] as &[u8]);
    }
}
