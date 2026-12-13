//! Chapter 16: the mistakes Robben and Vanhoef's 2026 study found in other
//! implementations (research/facts.md §6.5), each checked against pouch,
//! and the two things chapter 16's fuzzer found. One test per row of the
//! chapter's table.
//!   cargo test --release -p pouch --test ch16_study

use std::net::SocketAddr;

use pouch::noise::KeyPair;
use pouch::replay::Replay;
use pouch::{cookie, messages, transport, x25519};

fn pair(n: u8) -> KeyPair {
    KeyPair::from_private(x25519::clamp([n; 32]))
}

/// Letter 1 from Ira (key 1) to Raghav (key 2), and Ira's half-done
/// handshake.
fn letter1() -> ([u8; 148], pouch::noise::Initiator) {
    let ts = messages::timestamp(1_797_120_000, 0);
    messages::initiation(&pair(1), &pair(2).public, pair(3), 7, ts).unwrap()
}

#[test]
fn padding_84_bytes_leave_as_128() {
    // BoringTun sent its payloads unpadded (§6.5); chapter 6 pads to 16
    assert_eq!(transport::padded_len(84, 1420), 96);
    let letter = transport::seal(&[5; 32], 9, 0, &[0x45; 84], 1420).unwrap();
    assert_eq!(letter.len(), 16 + 96 + 16);
}

#[test]
fn the_send_counter_is_64_bits() {
    // BoringTun's counter was 32 bits wide on 32-bit machines (§6.5)
    let n = (1u64 << 32) + 5;
    let letter = transport::seal(&[5; 32], 9, n, &[], 1420).unwrap();
    assert_eq!(transport::outside(&letter).unwrap().counter, 4_294_967_301);
}

#[test]
fn a_copied_letter_is_refused() {
    // the sliding window (chapter 6): the same counter twice
    let mut w = Replay::new();
    assert!(w.check(5).accepted());
    assert!(!w.check(5).accepted());
}

#[test]
fn the_cookie_covers_the_port_too() {
    // BoringTun's cookie covered the IP address only (§6.5)
    let a: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let b: SocketAddr = "192.0.2.1:51821".parse().unwrap();
    assert_eq!(cookie::address_bytes(a, false).len(), 4 + 2);
    assert_ne!(
        cookie::address_bytes(a, false),
        cookie::address_bytes(b, false)
    );
}

#[test]
fn a_cookie_reply_opens_once() {
    // cookie-reply replay (§6.5): the jar forgets the mac1 it answered
    let (mut l1, _) = letter1();
    let ira_at: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let mut rng = pouch::keys::Random::Seeded(1);
    let mut checker = cookie::Checker::new(&pair(2).public);
    let reply = checker.reply(&l1, ira_at, 0, &mut rng);
    let mut jar = cookie::Jar::new(&pair(2).public);
    jar.sending(&mut l1, 0);
    assert!(jar.received(&reply, 0).is_ok());
    assert!(jar.received(&reply, 0).is_err());
}

#[test]
fn a_letter_2_opens_once() {
    // handshake-response replay (§6.5): a copy of letter 2 does not open
    // again (and `pouch up` forgets the handshake once letter 2 opens)
    let (l1, mut ira) = letter1();
    let mut hello = messages::read_initiation(&pair(2), &l1).unwrap();
    let (l2, _) = messages::response(&mut hello, &pair(4), 9).unwrap();
    assert!(messages::read_response(&mut ira, &pair(1), 7, &l2).is_ok());
    assert!(messages::read_response(&mut ira, &pair(1), 7, &l2).is_err());
}

#[test]
fn an_all_zero_public_key_is_refused() {
    // NetBSD took a low-order ephemeral key (§6.5); chapter 5 refuses
    // a key agreement that comes out all zeros
    assert!(x25519::shared_secret(&pair(1).private, &[0; 32]).is_err());
    let ts = messages::timestamp(1_797_120_000, 0);
    assert!(messages::initiation(&pair(1), &[0; 32], pair(3), 7, ts).is_err());
}

#[test]
fn the_three_reserved_bytes_must_be_zero() {
    // the fuzzer's first find: the type is 4 bytes, 1 0 0 0
    let (mut l1, _) = letter1();
    assert!(messages::is_type(&l1, 1));
    l1[2] = 0x80;
    assert!(!messages::is_type(&l1, 1));
    assert!(messages::read_initiation(&pair(2), &l1).is_err());
}

#[test]
fn a_short_letter_is_no_fit_not_a_panic() {
    // the fuzzer's second find: 28 bytes into mac1_fits and mac2_fits
    let short = [1u8; 28];
    assert!(!messages::mac1_fits(&short, &pair(2).public));
    let mut checker = cookie::Checker::new(&pair(2).public);
    let mut rng = pouch::keys::Random::Seeded(1);
    let from: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    assert!(!checker.mac2_fits(&short, from, 0, &mut rng));
}
