//! Chapter 5: the protocol's two first letters as bytes on the wire. The
//! initiation (148 bytes, type 1) and the response (92 bytes, type 2), the
//! whitepaper's 5.4.2 and 5.4.3: noise.rs makes the sealed middle, and this
//! file adds what Noise does not have: the type, the two docket numbers
//! (sender and receiver index) and mac1, the cheap check made with the
//! receiver's public key (5.4.4). The second 16-byte check is all zeros
//! here: nothing in pouch 0.5 fills it.
//!
//! Learning code: not audited, never for real secrets.

use crate::blake2s;
use crate::noise::{Initiator, KeyPair, Responder};

/// The prologue both sides stir in first, 34 bytes (the whitepaper, 5.4).
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
/// mac1's key is Hash(this ‖ the receiver's static public key).
pub const LABEL_MAC1: &[u8] = b"mac1----";

pub const INITIATION: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;

/// The extra lock slot, Q in the whitepaper: all zeros while unused.
pub const EMPTY_SLOT: [u8; 32] = [0; 32];

/// The two keys a finished handshake leaves on one side.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Session {
    pub send: [u8; 32],
    pub receive: [u8; 32],
    pub my_index: u32,
    pub their_index: u32,
}

/// The 12-byte clock reading of letter 1: 8 bytes of seconds since 1970
/// plus 2^62 + 10, big-endian, then 4 bytes of nanoseconds, big-endian,
/// with the low 24 bits cleared, as the kernel and wireguard-go do
/// (wireguard-go's tai64n.go: base 0x400000000000000a, whitenerMask).
pub fn timestamp(unix_seconds: u64, nanos: u32) -> [u8; 12] {
    let mut t = [0u8; 12];
    t[..8]
        .copy_from_slice(&(0x4000_0000_0000_000a + unix_seconds).to_be_bytes());
    t[8..].copy_from_slice(&(nanos & !0xff_ffff).to_be_bytes());
    t
}

/// The clock reading of letter 1 back as seconds since 1970 and
/// nanoseconds (chapter 7): the first 8 bytes minus 2^62 + 10.
pub fn clock_reading(t: &[u8; 12]) -> (u64, u32) {
    let label = u64::from_be_bytes(t[..8].try_into().expect("8 bytes"));
    let nanos = u32::from_be_bytes(t[8..].try_into().expect("4 bytes"));
    (label.saturating_sub(0x4000_0000_0000_000a), nanos)
}

/// mac1's key for letters to the owner of `public`.
pub fn mac1_key(public: &[u8; 32]) -> [u8; 32] {
    let mut b = blake2s::Blake2s::new(32);
    b.update(LABEL_MAC1);
    b.update(public);
    b.finish().try_into().expect("32 bytes")
}

/// Fill mac1 (keyed BLAKE2s, 16 bytes, over every byte before it, with
/// the receiver's key) and leave the last 16 bytes zero.
fn add_mac1(msg: &mut [u8], receiver: &[u8; 32]) {
    let at = msg.len() - 32;
    let m = blake2s::mac(&mac1_key(receiver), &msg[..at]);
    msg[at..at + 16].copy_from_slice(&m);
}

/// Is this a letter of type `kind`? The type is the first four bytes, a
/// little-endian number: 1 and then three zero bytes. Chapter 16: pouch
/// once read only the first byte, and took a letter with something in
/// the three reserved bytes, which the kernel (`SKB_TYPE_LE32` in
/// receive.c) and wireguard-go (`device/receive.go`) both drop.
pub fn is_type(msg: &[u8], kind: u8) -> bool {
    msg.get(..4) == Some(&[kind, 0, 0, 0][..])
}

/// Does mac1 fit, for a letter addressed to the owner of `mine`?
pub fn mac1_fits(msg: &[u8], mine: &[u8; 32]) -> bool {
    // Chapter 16: the fuzzer's find. Every caller checked the length
    // first; a new caller might not, and 31 bytes must not panic.
    let Some(at) = msg.len().checked_sub(32) else {
        return false;
    };
    let m = blake2s::mac(&mac1_key(mine), &msg[..at]);
    crate::aead::same(&m, &msg[at..at + 16])
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().expect("4 bytes"))
}

/// Letter 1, 148 bytes: type and 3 zero bytes, the sender index, then
/// Noise's e, sealed s and sealed timestamp, then mac1 and 16 zeros.
pub fn initiation(
    s: &KeyPair,
    responder: &[u8; 32],
    e: KeyPair,
    sender: u32,
    now: [u8; 12],
) -> Result<([u8; INITIATION_LEN], Initiator), String> {
    let mut ira = Initiator::new(IDENTIFIER, s.clone(), *responder, e);
    let mut msg = [0u8; INITIATION_LEN];
    msg[0] = INITIATION; // bytes 1-3 stay zero
    msg[4..8].copy_from_slice(&sender.to_le_bytes());
    let body = ira.write_first(&now)?; // 32 + 48 + 28 = 108
    msg[8..116].copy_from_slice(&body);
    add_mac1(&mut msg, responder);
    Ok((msg, ira))
}

/// What the responder learned from letter 1.
pub struct Hello {
    pub raghav: Responder,
    pub sender: u32,
    pub initiator: [u8; 32],
    pub timestamp: [u8; 12],
}

/// Read letter 1: check its size, type and mac1 first (cheap), then open
/// it (four key agreements' worth of work).
pub fn read_initiation(s: &KeyPair, msg: &[u8]) -> Result<Hello, String> {
    if msg.len() != INITIATION_LEN || !is_type(msg, INITIATION) {
        return Err(format!(
            "not a 148-byte type-1 letter ({} bytes)",
            msg.len()
        ));
    }
    if !mac1_fits(msg, &s.public) {
        return Err("mac1 does not fit: not made for our public key".into());
    }
    let mut raghav = Responder::new(IDENTIFIER, s.clone());
    let (initiator, ts) = raghav.read_first(&msg[8..116])?;
    let timestamp = ts.try_into().map_err(|_| "a timestamp is 12 bytes")?;
    Ok(Hello {
        raghav,
        sender: le32(&msg[4..8]),
        initiator,
        timestamp,
    })
}

/// Letter 2, 92 bytes: type and 3 zero bytes, our index, theirs, then
/// Noise's e and an empty payload sealed (16 bytes), mac1 and 16 zeros.
pub fn response(
    hello: &mut Hello,
    e: &KeyPair,
    sender: u32,
) -> Result<([u8; RESPONSE_LEN], Session), String> {
    response_with(hello, e, sender, &EMPTY_SLOT)
}

/// Chapter 15: the same letter 2, with `psk` in the extra lock slot.
pub fn response_with(
    hello: &mut Hello,
    e: &KeyPair,
    sender: u32,
    psk: &[u8; 32],
) -> Result<([u8; RESPONSE_LEN], Session), String> {
    let mut msg = [0u8; RESPONSE_LEN];
    msg[0] = RESPONSE;
    msg[4..8].copy_from_slice(&sender.to_le_bytes());
    msg[8..12].copy_from_slice(&hello.sender.to_le_bytes());
    let body = hello.raghav.write_second(e, psk, &[])?; // 32 + 16
    msg[12..60].copy_from_slice(&body);
    add_mac1(&mut msg, &hello.initiator);
    let (to_responder, to_initiator) = hello.raghav.chain.split();
    let session = Session {
        send: to_initiator,
        receive: to_responder,
        my_index: sender,
        their_index: hello.sender,
    };
    Ok((msg, session))
}

/// Read letter 2 as the initiator who sent letter 1 with index `sender`.
pub fn read_response(
    ira: &mut Initiator,
    s: &KeyPair,
    sender: u32,
    msg: &[u8],
) -> Result<Session, String> {
    read_response_with(ira, s, sender, msg, &EMPTY_SLOT)
}

/// Chapter 15: letter 2 read with `psk` in the extra lock slot; a letter
/// 2 made with a different key in the slot does not open.
pub fn read_response_with(
    ira: &mut Initiator,
    s: &KeyPair,
    sender: u32,
    msg: &[u8],
    psk: &[u8; 32],
) -> Result<Session, String> {
    if msg.len() != RESPONSE_LEN || !is_type(msg, RESPONSE) {
        return Err(format!(
            "not a 92-byte type-2 letter ({} bytes)",
            msg.len()
        ));
    }
    if le32(&msg[8..12]) != sender {
        return Err("its receiver index is not our sender index".into());
    }
    if !mac1_fits(msg, &s.public) {
        return Err("mac1 does not fit: not made for our public key".into());
    }
    ira.read_second(&msg[12..60], psk)?;
    let (to_responder, to_initiator) = ira.chain.split();
    Ok(Session {
        send: to_responder,
        receive: to_initiator,
        my_index: sender,
        their_index: le32(&msg[4..8]),
    })
}

/// The fields of a letter, by name and size, in order, for the book's
/// output and the size tests.
pub fn fields(kind: u8) -> &'static [(&'static str, usize)] {
    match kind {
        INITIATION => &[
            ("type", 1),
            ("reserved", 3),
            ("sender index", 4),
            ("ephemeral", 32),
            ("static, sealed", 48),
            ("timestamp, sealed", 28),
            ("mac1", 16),
            ("mac2", 16),
        ],
        RESPONSE => &[
            ("type", 1),
            ("reserved", 3),
            ("sender index", 4),
            ("receiver index", 4),
            ("ephemeral", 32),
            ("empty, sealed", 16),
            ("mac1", 16),
            ("mac2", 16),
        ],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(b: u8) -> KeyPair {
        KeyPair::from_private([b; 32])
    }

    #[test]
    fn sizes() {
        let sum = |k| fields(k).iter().map(|f| f.1).sum::<usize>();
        assert_eq!(sum(INITIATION), 148);
        assert_eq!(sum(RESPONSE), 92);
        assert_eq!(IDENTIFIER.len(), 34);
        assert_eq!(crate::noise::CONSTRUCTION.len(), 37);
    }

    #[test]
    fn a_whole_handshake() {
        let (si, sr) = (pair(1), pair(2));
        let now = timestamp(1_797_120_000, 0);
        let (m1, mut ira) =
            initiation(&si, &sr.public, pair(3), 7, now).unwrap();
        let mut hello = read_initiation(&sr, &m1).unwrap();
        assert_eq!((hello.sender, hello.initiator), (7, si.public));
        assert_eq!(hello.timestamp, now);
        let (m2, r) = response(&mut hello, &pair(4), 9).unwrap();
        let i = read_response(&mut ira, &si, 7, &m2).unwrap();
        assert_eq!((i.send, i.receive), (r.receive, r.send));
        assert_eq!((i.their_index, r.their_index), (9, 7));
    }

    #[test]
    fn mac1_is_checked_first() {
        let sr = pair(2);
        let now = timestamp(0, 0);
        let (mut m1, _) =
            initiation(&pair(1), &sr.public, pair(3), 7, now).unwrap();
        m1[116..132].fill(0);
        let e = read_initiation(&sr, &m1).err().unwrap();
        assert!(e.contains("mac1"), "{e}");
    }

    #[test]
    fn the_clock_reading() {
        let t = timestamp(1_797_120_000, 0x1234_5678);
        assert_eq!(&t[..8], &(0x4000_0000_6b1d_e00a_u64).to_be_bytes());
        assert_eq!(&t[8..], &[0x12, 0x00, 0x00, 0x00]);
        assert_eq!(clock_reading(&t), (1_797_120_000, 0x1200_0000));
    }
}
