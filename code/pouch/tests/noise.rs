//! The published Noise test vector for this exact recipe: the one entry
//! with "protocol_name": "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s" in
//! cacophony's vectors/cacophony.txt, at commit
//! 8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247
//! (https://github.com/haskell-cryptography/cacophony; the file's SHA-256
//! 3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae,
//! fetched 2026-12-13; snow's tests/vectors/cacophony.txt carries the same
//! entry). cacophony is BSD-3-Clause; only these test values are copied.
//!
//! There are no official vectors for the protocol's whole messages
//! (research/facts.md, trap 1), so the Noise core is checked here with the
//! vector's own prologue ("John Galt"), payloads and extra-slot key, and
//! the protocol's own prologue is used only after this passes (trap 2).

use pouch::aead;
use pouch::noise::{Initiator, KeyPair, Responder};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn key(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

const PROLOGUE: &str = "4a6f686e2047616c74";
const PSK: &str =
    "54686973206973206d7920417573747269616e20706572737065637469766521";
const INIT_STATIC: &str =
    "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1";
const INIT_EPHEMERAL: &str =
    "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a";
const INIT_REMOTE_STATIC: &str =
    "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62";
const RESP_STATIC: &str =
    "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893";
const RESP_EPHEMERAL: &str =
    "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b";
const HANDSHAKE_HASH: &str =
    "f5191b875290abcd41347ac3622d9679688a7e980229cb937ef748336cfde0e5";

/// (payload, ciphertext): two handshake letters, then four ordinary
/// letters, the first, third and fifth from the initiator.
const MESSAGES: [(&str, &str); 6] = [
    (
        "4c756477696720766f6e204d69736573",
        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944\
         001e21de9f98ddd8e2ad57527207feb56253c9c94a9e496782ecfcb2a75fbcaf\
         1b52948cc48daefe660c62119ab5000980c84831215f2441eba616548e832985\
         464cf17e51ee93109008399a21f7e13f",
    ),
    (
        "4d757272617920526f746862617264",
        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843\
         cb765f2caef0751b8f007572dab0322217755c0632f365717edbf34d33e87a",
    ),
    (
        "462e20412e20486179656b",
        "8153ca9833bc3c1b91a7e66e5f4d4f5b59bf9e64c2f20d15f0bba7",
    ),
    (
        "4361726c204d656e676572",
        "07af0c9c86e1b4e80f36b04ff7688d51141af3debd0332f0a705ef",
    ),
    (
        "4a65616e2d426170746973746520536179",
        "6ab1467c0448cc78394494abaaf23afce0e234315d6e2624dcbfa8a21c1c4d073d",
    ),
    (
        "457567656e2042f6686d20766f6e2042617765726b",
        "dfc346c0d2296ae6cf1acf6f12b8456a1dba228cf8d8b774aacf1c47fc53aa80eb\
         c7a4c292",
    ),
];

#[test]
fn the_keys_are_the_vectors() {
    // init_remote_static is the responder's public key: X25519 agrees.
    let r = KeyPair::from_private(key(RESP_STATIC));
    assert_eq!(r.public, key(INIT_REMOTE_STATIC));
}

#[test]
fn cacophony_ikpsk2_both_sides() {
    let prologue = unhex(PROLOGUE);
    let psk = key(PSK);
    let si = KeyPair::from_private(key(INIT_STATIC));
    let sr = KeyPair::from_private(key(RESP_STATIC));
    let ei = KeyPair::from_private(key(INIT_EPHEMERAL));
    let er = KeyPair::from_private(key(RESP_EPHEMERAL));
    let mut ira = Initiator::new(&prologue, si.clone(), sr.public, ei);
    let mut raghav = Responder::new(&prologue, sr);

    // Letter 1: 32 + 48 + 16 + 16 = 112 bytes, byte for byte.
    let (p1, c1) = MESSAGES[0];
    let m1 = ira.write_first(&unhex(p1)).unwrap();
    assert_eq!(m1.len(), 112);
    assert_eq!(m1, unhex(c1));
    let (who, said) = raghav.read_first(&m1).unwrap();
    assert_eq!(who, si.public);
    assert_eq!(said, unhex(p1));

    // Letter 2: 32 + 15 + 16 = 63 bytes.
    let (p2, c2) = MESSAGES[1];
    let m2 = raghav.write_second(&er, &psk, &unhex(p2)).unwrap();
    assert_eq!(m2, unhex(c2));
    assert_eq!(ira.read_second(&m2, &psk).unwrap(), unhex(p2));

    // The handshake hash, the fingerprint of the whole conversation.
    assert_eq!(ira.chain.h, key(HANDSHAKE_HASH));
    assert_eq!(raghav.chain.h, key(HANDSHAKE_HASH));

    // The two keys at the end: letters 3 to 6 seal under them with
    // counters 0, 1 in each direction and nothing as the outside label.
    let (to_raghav, to_ira) = ira.chain.split();
    assert_eq!(raghav.chain.split(), (to_raghav, to_ira));
    for (i, (p, c)) in MESSAGES[2..].iter().enumerate() {
        let k = if i % 2 == 0 { &to_raghav } else { &to_ira };
        let n = aead::counter_nonce((i / 2) as u64);
        assert_eq!(
            aead::seal(k, &n, &[], &unhex(p)),
            unhex(c),
            "letter {}",
            i + 3
        );
    }
}

#[test]
fn one_changed_byte_in_letter_1_is_refused() {
    let prologue = unhex(PROLOGUE);
    let si = KeyPair::from_private(key(INIT_STATIC));
    let sr = KeyPair::from_private(key(RESP_STATIC));
    let ei = KeyPair::from_private(key(INIT_EPHEMERAL));
    let mut ira = Initiator::new(&prologue, si, sr.public, ei);
    let mut m1 = ira.write_first(&unhex(MESSAGES[0].0)).unwrap();
    m1[40] ^= 1; // inside the sealed static key
    assert!(Responder::new(&prologue, sr).read_first(&m1).is_err());
}
