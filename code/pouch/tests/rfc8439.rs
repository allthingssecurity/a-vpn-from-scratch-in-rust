//! Every test vector in RFC 8439 (June 2018), sections 2.1.1 to 2.8.2 and
//! Appendix A.1 to A.5, copied from https://www.rfc-editor.org/rfc/rfc8439.txt
//! (IETF test data). The referee's answer sheet: pouch's ChaCha20, Poly1305
//! and ChaCha20-Poly1305 must give every byte.
//!
//! The nonces are the RFC's own, byte for byte. Some begin 00 00 00 00 like
//! the protocol's (aead::counter_nonce), some do not (2.8.2's 07 00 00 00);
//! the code under test takes whatever 12 bytes it is given.

use pouch::{aead, chacha20, poly1305};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn key(s: &str) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
}

fn nonce(s: &str) -> [u8; 12] {
    hex(s).try_into().expect("12 bytes")
}

fn block(k: &str, counter: u32, n: &str, want: &str) {
    let got = chacha20::block(&key(k), counter, &nonce(n));
    assert_eq!(got.to_vec(), hex(want));
}

fn cipher(k: &str, counter: u32, n: &str, plain: &str, want: &str) {
    let mut m = hex(plain);
    chacha20::xor_keystream(&key(k), counter, &nonce(n), &mut m);
    assert_eq!(m, hex(want));
}

fn mac(k: &str, msg: &str, want: &str) {
    let got = poly1305::tag(&key(k), &hex(msg));
    assert_eq!(got.to_vec(), hex(want));
}

fn keygen(k: &str, n: &str, want: &str) {
    let got = aead::poly_key(&key(k), &nonce(n));
    assert_eq!(got.to_vec(), hex(want));
}

const KEY_00_1F: &str = "
        00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
        10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f";

const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: \
    If I could offer you only one tip for the future, sunscreen would be it.";

// 2.1.1: the quarter round on four numbers.
#[test]
fn s2_1_1_quarter_round() {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567]);
    chacha20::quarter_round(&mut s, 0, 1, 2, 3);
    assert_eq!(s[..4], [0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb]);
}

// 2.2.1: QUARTERROUND(2, 7, 8, 13) on a whole state.
#[test]
fn s2_2_1_quarter_round_on_the_state() {
    let mut s = [
        0x879531e0, 0xc5ecf37d, 0x516461b1, 0xc9a62f8a, //
        0x44c20ef3, 0x3390af7f, 0xd9fc690b, 0x2a5f714c, //
        0x53372767, 0xb00a5631, 0x974c541a, 0x359e9963, //
        0x5c971061, 0x3d631689, 0x2098d9d6, 0x91dbd320,
    ];
    let mut want = s;
    want[2] = 0xbdb886dc;
    want[7] = 0xcfacafd2;
    want[8] = 0xe46bea80;
    want[13] = 0xccc07c79;
    chacha20::quarter_round(&mut s, 2, 7, 8, 13);
    assert_eq!(s, want);
}

// 2.3.2: the block function, state by state.
#[test]
fn s2_3_2_block() {
    let k = key(KEY_00_1F);
    let n = nonce("00 00 00 09 00 00 00 4a 00 00 00 00");
    let mut s = chacha20::state(&k, 1, &n);
    assert_eq!(
        s,
        [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, //
            0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, //
            0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c, //
            0x00000001, 0x09000000, 0x4a000000, 0x00000000,
        ]
    );
    chacha20::rounds(&mut s);
    assert_eq!(
        s,
        [
            0x837778ab, 0xe238d763, 0xa67ae21e, 0x5950bb2f, //
            0xc4f2d0c7, 0xfc62bb2f, 0x8fa018fc, 0x3f5ec7b7, //
            0x335271c2, 0xf29489f3, 0xeabda8fc, 0x82e46ebd, //
            0xd19c12b4, 0xb04e16de, 0x9e83d0cb, 0x4e3c50a2,
        ]
    );
    block(
        KEY_00_1F,
        1,
        "00 00 00 09 00 00 00 4a 00 00 00 00",
        "
        10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4
        c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e
        d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2
        b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e",
    );
}

// 2.4.2: the cipher, two blocks of keystream from counter 1.
#[test]
fn s2_4_2_cipher() {
    let mut m = SUNSCREEN.to_vec();
    let n = nonce("00 00 00 00 00 00 00 4a 00 00 00 00");
    chacha20::xor_keystream(&key(KEY_00_1F), 1, &n, &mut m);
    let want = hex("
        6e 2e 35 9a 25 68 f9 80 41 ba 07 28 dd 0d 69 81
        e9 7e 7a ec 1d 43 60 c2 0a 27 af cc fd 9f ae 0b
        f9 1b 65 c5 52 47 33 ab 8f 59 3d ab cd 62 b3 57
        16 39 d6 24 e6 51 52 ab 8f 53 0c 35 9f 08 61 d8
        07 ca 0d bf 50 0d 6a 61 56 a3 8e 08 8a 22 b6 5e
        52 bc 51 4d 16 cc f8 06 81 8c e9 1a b7 79 37 36
        5a f9 0b bf 74 a3 5b e6 b4 0b 8e ed f2 78 5e 42
        87 4d");
    assert_eq!(m, want);
}

// 2.5.2: Poly1305 on "Cryptographic Forum Research Group".
#[test]
fn s2_5_2_poly1305() {
    let msg = b"Cryptographic Forum Research Group";
    let k = key("
        85 d6 be 78 57 55 6d 33 7f 44 52 fe 42 d5 06 a8
        01 03 80 8a fb 0d b2 fd 4a bf f6 af 41 49 f5 1b");
    let want = hex("a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9");
    assert_eq!(poly1305::tag(&k, msg).to_vec(), want);
}

// 2.6.2: Poly1305's one-time key from ChaCha20's block 0.
#[test]
fn s2_6_2_poly1305_key() {
    keygen(
        "
        80 81 82 83 84 85 86 87 88 89 8a 8b 8c 8d 8e 8f
        90 91 92 93 94 95 96 97 98 99 9a 9b 9c 9d 9e 9f",
        "00 00 00 00 00 01 02 03 04 05 06 07",
        "
        8a d5 a0 8b 90 5f 81 cc 81 50 40 27 4a b2 94 71
        a8 33 b6 37 e3 fd 0d a5 08 db b8 e2 fd d1 a6 46",
    );
}

// 2.8.2: the AEAD. The nonce is the RFC's "32-bit fixed-common part"
// 07 00 00 00, then the IV 40 41 ... 47.
#[test]
fn s2_8_2_aead() {
    let k = key("
        80 81 82 83 84 85 86 87 88 89 8a 8b 8c 8d 8e 8f
        90 91 92 93 94 95 96 97 98 99 9a 9b 9c 9d 9e 9f");
    let n = nonce("07 00 00 00 40 41 42 43 44 45 46 47");
    let aad = hex("50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7");
    let want = hex("
        d3 1a 8d 34 64 8e 60 db 7b 86 af bc 53 ef 7e c2
        a4 ad ed 51 29 6e 08 fe a9 e2 b5 a7 36 ee 62 d6
        3d be a4 5e 8c a9 67 12 82 fa fb 69 da 92 72 8b
        1a 71 de 0a 9e 06 0b 29 05 d6 a5 b6 7e cd 3b 36
        92 dd bd 7f 2d 77 8b 8c 98 03 ae e3 28 09 1b 58
        fa b3 24 e4 fa d6 75 94 55 85 80 8b 48 31 d7 bc
        3f f4 de f0 8e 4b 7a 9d e5 76 d2 65 86 ce c6 4b
        61 16
        1a e1 0b 59 4f 09 e2 6a 7e 90 2e cb d0 60 06 91");
    let sealed = aead::seal(&k, &n, &aad, SUNSCREEN);
    assert_eq!(sealed, want);
    assert_eq!(aead::open(&k, &n, &aad, &sealed).unwrap(), SUNSCREEN);
}

// A.1, test vector #1: the block function.
#[test]
fn a1_1_block() {
    block(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        0,
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "
          76 b8 e0 ad a0 f1 3d 90 40 5d 6a e5 53 86 bd 28
          bd d2 19 b8 a0 8d ed 1a a8 36 ef cc 8b 77 0d c7
          da 41 59 7c 51 57 48 8d 77 24 e0 3f b8 d8 4a 37
          6a 43 b8 f4 15 18 a1 1c c3 87 b6 69 b2 ee 65 86
        ",
    );
}

// A.1, test vector #2: the block function.
#[test]
fn a1_2_block() {
    block(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        1,
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "
          9f 07 e7 be 55 51 38 7a 98 ba 97 7c 73 2d 08 0d
          cb 0f 29 a0 48 e3 65 69 12 c6 53 3e 32 ee 7a ed
          29 b7 21 76 9c e6 4e 43 d5 71 33 b0 74 d8 39 d5
          31 ed 1f 28 51 0a fb 45 ac e1 0a 1f 4b 79 4d 6f
        ",
    );
}

// A.1, test vector #3: the block function.
#[test]
fn a1_3_block() {
    block(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01
        ",
        1,
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "
          3a eb 52 24 ec f8 49 92 9b 9d 82 8d b1 ce d4 dd
          83 20 25 e8 01 8b 81 60 b8 22 84 f3 c9 49 aa 5a
          8e ca 00 bb b4 a7 3b da d1 92 b5 c4 2f 73 f2 fd
          4e 27 36 44 c8 b3 61 25 a6 4a dd eb 00 6c 13 a0
        ",
    );
}

// A.1, test vector #4: the block function.
#[test]
fn a1_4_block() {
    block(
        "
          00 ff 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        2,
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "
          72 d5 4d fb f1 2e c4 4b 36 26 92 df 94 13 7f 32
          8f ea 8d a7 39 90 26 5e c1 bb be a1 ae 9a f0 ca
          13 b2 5a a2 6c b4 a6 48 cb 9b 9d 1b e6 5b 2c 09
          24 a6 6c 54 d5 45 ec 1b 73 74 f4 87 2e 99 f0 96
        ",
    );
}

// A.1, test vector #5: the block function.
#[test]
fn a1_5_block() {
    block(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        0,
        "00 00 00 00 00 00 00 00 00 00 00 02",
        "
          c2 c6 4d 37 8c d5 36 37 4a e2 04 b9 ef 93 3f cd
          1a 8b 22 88 b3 df a4 96 72 ab 76 5b 54 ee 27 c7
          8a 97 0e 0e 95 5c 14 f3 a8 8e 74 1b 97 c2 86 f7
          5f 8f c2 99 e8 14 83 62 fa 19 8a 39 53 1b ed 6d
        ",
    );
}

// A.2, test vector #1: ChaCha20 encryption.
#[test]
fn a2_1_cipher() {
    cipher(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        0,
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "
          76 b8 e0 ad a0 f1 3d 90 40 5d 6a e5 53 86 bd 28
          bd d2 19 b8 a0 8d ed 1a a8 36 ef cc 8b 77 0d c7
          da 41 59 7c 51 57 48 8d 77 24 e0 3f b8 d8 4a 37
          6a 43 b8 f4 15 18 a1 1c c3 87 b6 69 b2 ee 65 86
        ",
    );
}

// A.2, test vector #2: ChaCha20 encryption.
#[test]
fn a2_2_cipher() {
    cipher(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01
        ",
        1,
        "00 00 00 00 00 00 00 00 00 00 00 02",
        "
          41 6e 79 20 73 75 62 6d 69 73 73 69 6f 6e 20 74
          6f 20 74 68 65 20 49 45 54 46 20 69 6e 74 65 6e
          64 65 64 20 62 79 20 74 68 65 20 43 6f 6e 74 72
          69 62 75 74 6f 72 20 66 6f 72 20 70 75 62 6c 69
          63 61 74 69 6f 6e 20 61 73 20 61 6c 6c 20 6f 72
          20 70 61 72 74 20 6f 66 20 61 6e 20 49 45 54 46
          20 49 6e 74 65 72 6e 65 74 2d 44 72 61 66 74 20
          6f 72 20 52 46 43 20 61 6e 64 20 61 6e 79 20 73
          74 61 74 65 6d 65 6e 74 20 6d 61 64 65 20 77 69
          74 68 69 6e 20 74 68 65 20 63 6f 6e 74 65 78 74
          20 6f 66 20 61 6e 20 49 45 54 46 20 61 63 74 69
          76 69 74 79 20 69 73 20 63 6f 6e 73 69 64 65 72
          65 64 20 61 6e 20 22 49 45 54 46 20 43 6f 6e 74
          72 69 62 75 74 69 6f 6e 22 2e 20 53 75 63 68 20
          73 74 61 74 65 6d 65 6e 74 73 20 69 6e 63 6c 75
          64 65 20 6f 72 61 6c 20 73 74 61 74 65 6d 65 6e
          74 73 20 69 6e 20 49 45 54 46 20 73 65 73 73 69
          6f 6e 73 2c 20 61 73 20 77 65 6c 6c 20 61 73 20
          77 72 69 74 74 65 6e 20 61 6e 64 20 65 6c 65 63
          74 72 6f 6e 69 63 20 63 6f 6d 6d 75 6e 69 63 61
          74 69 6f 6e 73 20 6d 61 64 65 20 61 74 20 61 6e
          79 20 74 69 6d 65 20 6f 72 20 70 6c 61 63 65 2c
          20 77 68 69 63 68 20 61 72 65 20 61 64 64 72 65
          73 73 65 64 20 74 6f
        ",
        "
          a3 fb f0 7d f3 fa 2f de 4f 37 6c a2 3e 82 73 70
          41 60 5d 9f 4f 4f 57 bd 8c ff 2c 1d 4b 79 55 ec
          2a 97 94 8b d3 72 29 15 c8 f3 d3 37 f7 d3 70 05
          0e 9e 96 d6 47 b7 c3 9f 56 e0 31 ca 5e b6 25 0d
          40 42 e0 27 85 ec ec fa 4b 4b b5 e8 ea d0 44 0e
          20 b6 e8 db 09 d8 81 a7 c6 13 2f 42 0e 52 79 50
          42 bd fa 77 73 d8 a9 05 14 47 b3 29 1c e1 41 1c
          68 04 65 55 2a a6 c4 05 b7 76 4d 5e 87 be a8 5a
          d0 0f 84 49 ed 8f 72 d0 d6 62 ab 05 26 91 ca 66
          42 4b c8 6d 2d f8 0e a4 1f 43 ab f9 37 d3 25 9d
          c4 b2 d0 df b4 8a 6c 91 39 dd d7 f7 69 66 e9 28
          e6 35 55 3b a7 6c 5c 87 9d 7b 35 d4 9e b2 e6 2b
          08 71 cd ac 63 89 39 e2 5e 8a 1e 0e f9 d5 28 0f
          a8 ca 32 8b 35 1c 3c 76 59 89 cb cf 3d aa 8b 6c
          cc 3a af 9f 39 79 c9 2b 37 20 fc 88 dc 95 ed 84
          a1 be 05 9c 64 99 b9 fd a2 36 e7 e8 18 b0 4b 0b
          c3 9c 1e 87 6b 19 3b fe 55 69 75 3f 88 12 8c c0
          8a aa 9b 63 d1 a1 6f 80 ef 25 54 d7 18 9c 41 1f
          58 69 ca 52 c5 b8 3f a3 6f f2 16 b9 c1 d3 00 62
          be bc fd 2d c5 bc e0 91 19 34 fd a7 9a 86 f6 e6
          98 ce d7 59 c3 ff 9b 64 77 33 8f 3d a4 f9 cd 85
          14 ea 99 82 cc af b3 41 b2 38 4d d9 02 f3 d1 ab
          7a c6 1d d2 9c 6f 21 ba 5b 86 2f 37 30 e3 7c fd
          c4 fd 80 6c 22 f2 21
        ",
    );
}

// A.2, test vector #3: ChaCha20 encryption.
#[test]
fn a2_3_cipher() {
    cipher(
        "
          1c 92 40 a5 eb 55 d3 8a f3 33 88 86 04 f6 b5 f0
          47 39 17 c1 40 2b 80 09 9d ca 5c bc 20 70 75 c0
        ",
        42,
        "00 00 00 00 00 00 00 00 00 00 00 02",
        "
          27 54 77 61 73 20 62 72 69 6c 6c 69 67 2c 20 61
          6e 64 20 74 68 65 20 73 6c 69 74 68 79 20 74 6f
          76 65 73 0a 44 69 64 20 67 79 72 65 20 61 6e 64
          20 67 69 6d 62 6c 65 20 69 6e 20 74 68 65 20 77
          61 62 65 3a 0a 41 6c 6c 20 6d 69 6d 73 79 20 77
          65 72 65 20 74 68 65 20 62 6f 72 6f 67 6f 76 65
          73 2c 0a 41 6e 64 20 74 68 65 20 6d 6f 6d 65 20
          72 61 74 68 73 20 6f 75 74 67 72 61 62 65 2e
        ",
        "
          62 e6 34 7f 95 ed 87 a4 5f fa e7 42 6f 27 a1 df
          5f b6 91 10 04 4c 0d 73 11 8e ff a9 5b 01 e5 cf
          16 6d 3d f2 d7 21 ca f9 b2 1e 5f b1 4c 61 68 71
          fd 84 c5 4f 9d 65 b2 83 19 6c 7f e4 f6 05 53 eb
          f3 9c 64 02 c4 22 34 e3 2a 35 6b 3e 76 43 12 a6
          1a 55 32 05 57 16 ea d6 96 25 68 f8 7d 3f 3f 77
          04 c6 a8 d1 bc d1 bf 4d 50 d6 15 4b 6d a7 31 b1
          87 b5 8d fd 72 8a fa 36 75 7a 79 7a c1 88 d1
        ",
    );
}

// A.3, test vector #1: Poly1305.
#[test]
fn a3_1_poly1305() {
    mac(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    );
}

// A.3, test vector #2: Poly1305.
#[test]
fn a3_2_poly1305() {
    mac(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          36 e5 f6 b5 c5 e0 60 70 f0 ef ca 96 22 7a 86 3e
        ",
        "
          41 6e 79 20 73 75 62 6d 69 73 73 69 6f 6e 20 74
          6f 20 74 68 65 20 49 45 54 46 20 69 6e 74 65 6e
          64 65 64 20 62 79 20 74 68 65 20 43 6f 6e 74 72
          69 62 75 74 6f 72 20 66 6f 72 20 70 75 62 6c 69
          63 61 74 69 6f 6e 20 61 73 20 61 6c 6c 20 6f 72
          20 70 61 72 74 20 6f 66 20 61 6e 20 49 45 54 46
          20 49 6e 74 65 72 6e 65 74 2d 44 72 61 66 74 20
          6f 72 20 52 46 43 20 61 6e 64 20 61 6e 79 20 73
          74 61 74 65 6d 65 6e 74 20 6d 61 64 65 20 77 69
          74 68 69 6e 20 74 68 65 20 63 6f 6e 74 65 78 74
          20 6f 66 20 61 6e 20 49 45 54 46 20 61 63 74 69
          76 69 74 79 20 69 73 20 63 6f 6e 73 69 64 65 72
          65 64 20 61 6e 20 22 49 45 54 46 20 43 6f 6e 74
          72 69 62 75 74 69 6f 6e 22 2e 20 53 75 63 68 20
          73 74 61 74 65 6d 65 6e 74 73 20 69 6e 63 6c 75
          64 65 20 6f 72 61 6c 20 73 74 61 74 65 6d 65 6e
          74 73 20 69 6e 20 49 45 54 46 20 73 65 73 73 69
          6f 6e 73 2c 20 61 73 20 77 65 6c 6c 20 61 73 20
          77 72 69 74 74 65 6e 20 61 6e 64 20 65 6c 65 63
          74 72 6f 6e 69 63 20 63 6f 6d 6d 75 6e 69 63 61
          74 69 6f 6e 73 20 6d 61 64 65 20 61 74 20 61 6e
          79 20 74 69 6d 65 20 6f 72 20 70 6c 61 63 65 2c
          20 77 68 69 63 68 20 61 72 65 20 61 64 64 72 65
          73 73 65 64 20 74 6f
        ",
        "36 e5 f6 b5 c5 e0 60 70 f0 ef ca 96 22 7a 86 3e",
    );
}

// A.3, test vector #3: Poly1305.
#[test]
fn a3_3_poly1305() {
    mac(
        "
          36 e5 f6 b5 c5 e0 60 70 f0 ef ca 96 22 7a 86 3e
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "
          41 6e 79 20 73 75 62 6d 69 73 73 69 6f 6e 20 74
          6f 20 74 68 65 20 49 45 54 46 20 69 6e 74 65 6e
          64 65 64 20 62 79 20 74 68 65 20 43 6f 6e 74 72
          69 62 75 74 6f 72 20 66 6f 72 20 70 75 62 6c 69
          63 61 74 69 6f 6e 20 61 73 20 61 6c 6c 20 6f 72
          20 70 61 72 74 20 6f 66 20 61 6e 20 49 45 54 46
          20 49 6e 74 65 72 6e 65 74 2d 44 72 61 66 74 20
          6f 72 20 52 46 43 20 61 6e 64 20 61 6e 79 20 73
          74 61 74 65 6d 65 6e 74 20 6d 61 64 65 20 77 69
          74 68 69 6e 20 74 68 65 20 63 6f 6e 74 65 78 74
          20 6f 66 20 61 6e 20 49 45 54 46 20 61 63 74 69
          76 69 74 79 20 69 73 20 63 6f 6e 73 69 64 65 72
          65 64 20 61 6e 20 22 49 45 54 46 20 43 6f 6e 74
          72 69 62 75 74 69 6f 6e 22 2e 20 53 75 63 68 20
          73 74 61 74 65 6d 65 6e 74 73 20 69 6e 63 6c 75
          64 65 20 6f 72 61 6c 20 73 74 61 74 65 6d 65 6e
          74 73 20 69 6e 20 49 45 54 46 20 73 65 73 73 69
          6f 6e 73 2c 20 61 73 20 77 65 6c 6c 20 61 73 20
          77 72 69 74 74 65 6e 20 61 6e 64 20 65 6c 65 63
          74 72 6f 6e 69 63 20 63 6f 6d 6d 75 6e 69 63 61
          74 69 6f 6e 73 20 6d 61 64 65 20 61 74 20 61 6e
          79 20 74 69 6d 65 20 6f 72 20 70 6c 61 63 65 2c
          20 77 68 69 63 68 20 61 72 65 20 61 64 64 72 65
          73 73 65 64 20 74 6f
        ",
        "f3 47 7e 7c d9 54 17 af 89 a6 b8 79 4c 31 0c f0",
    );
}

// A.3, test vector #4: Poly1305.
#[test]
fn a3_4_poly1305() {
    mac(
        "
          1c 92 40 a5 eb 55 d3 8a f3 33 88 86 04 f6 b5 f0
          47 39 17 c1 40 2b 80 09 9d ca 5c bc 20 70 75 c0
        ",
        "
          27 54 77 61 73 20 62 72 69 6c 6c 69 67 2c 20 61
          6e 64 20 74 68 65 20 73 6c 69 74 68 79 20 74 6f
          76 65 73 0a 44 69 64 20 67 79 72 65 20 61 6e 64
          20 67 69 6d 62 6c 65 20 69 6e 20 74 68 65 20 77
          61 62 65 3a 0a 41 6c 6c 20 6d 69 6d 73 79 20 77
          65 72 65 20 74 68 65 20 62 6f 72 6f 67 6f 76 65
          73 2c 0a 41 6e 64 20 74 68 65 20 6d 6f 6d 65 20
          72 61 74 68 73 20 6f 75 74 67 72 61 62 65 2e
        ",
        "45 41 66 9a 7e aa ee 61 e7 08 dc 7c bc c5 eb 62",
    );
}

// A.3, test vector #5: Poly1305.
#[test]
fn a3_5_poly1305() {
    mac(
        "
          02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff",
        "03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    );
}

// A.3, test vector #6: Poly1305.
#[test]
fn a3_6_poly1305() {
    mac(
        "
          02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
        ",
        "02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
        "03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    );
}

// A.3, test vector #7: Poly1305.
#[test]
fn a3_7_poly1305() {
    mac(
        "
          01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "
          ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
          f0 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
          11 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "05 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    );
}

// A.3, test vector #8: Poly1305.
#[test]
fn a3_8_poly1305() {
    mac(
        "
          01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "
          ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
          fb fe fe fe fe fe fe fe fe fe fe fe fe fe fe fe
          01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01
        ",
        "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    );
}

// A.3, test vector #9: Poly1305.
#[test]
fn a3_9_poly1305() {
    mac(
        "
          02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "fd ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff",
        "fa ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff",
    );
}

// A.3, test vector #10: Poly1305.
#[test]
fn a3_10_poly1305() {
    mac(
        "
          01 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "
          e3 35 94 d7 50 5e 43 b9 00 00 00 00 00 00 00 00
          33 94 d7 50 5e 43 79 cd 01 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "14 00 00 00 00 00 00 00 55 00 00 00 00 00 00 00",
    );
}

// A.3, test vector #11: Poly1305.
#[test]
fn a3_11_poly1305() {
    mac(
        "
          01 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "
          e3 35 94 d7 50 5e 43 b9 00 00 00 00 00 00 00 00
          33 94 d7 50 5e 43 79 cd 01 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "13 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    );
}

// A.4, test vector #1: Poly1305 key generation.
#[test]
fn a4_1_poly1305_key() {
    keygen(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        ",
        "00 00 00 00 00 00 00 00 00 00 00 00",
        "
          76 b8 e0 ad a0 f1 3d 90 40 5d 6a e5 53 86 bd 28
          bd d2 19 b8 a0 8d ed 1a a8 36 ef cc 8b 77 0d c7
        ",
    );
}

// A.4, test vector #2: Poly1305 key generation.
#[test]
fn a4_2_poly1305_key() {
    keygen(
        "
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
          00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01
        ",
        "00 00 00 00 00 00 00 00 00 00 00 02",
        "
          ec fa 25 4f 84 5f 64 74 73 d3 cb 14 0d a9 e8 76
          06 cb 33 06 6c 44 7b 87 bc 26 66 dd e3 fb b7 39
        ",
    );
}

// A.4, test vector #3: Poly1305 key generation.
#[test]
fn a4_3_poly1305_key() {
    keygen(
        "
          1c 92 40 a5 eb 55 d3 8a f3 33 88 86 04 f6 b5 f0
          47 39 17 c1 40 2b 80 09 9d ca 5c bc 20 70 75 c0
        ",
        "00 00 00 00 00 00 00 00 00 00 00 02",
        "
          96 5e 3b c6 f9 ec 7e d9 56 08 08 f4 d2 29 f9 4b
          13 7f f2 75 ca 9b 3f cb dd 59 de aa d2 33 10 ae
        ",
    );
}

// A.5: ChaCha20-Poly1305 decryption. Its nonce happens to have the
// protocol's layout: 4 zero bytes, then 8 more.
#[test]
fn a5_aead_decryption() {
    let k = key("
          1c 92 40 a5 eb 55 d3 8a f3 33 88 86 04 f6 b5 f0
          47 39 17 c1 40 2b 80 09 9d ca 5c bc 20 70 75 c0
        ");
    let n = nonce("00 00 00 00 01 02 03 04 05 06 07 08");
    let aad = hex("f3 33 88 86 00 00 00 00 00 00 4e 91");
    let mut sealed = hex("
          64 a0 86 15 75 86 1a f4 60 f0 62 c7 9b e6 43 bd
          5e 80 5c fd 34 5c f3 89 f1 08 67 0a c7 6c 8c b2
          4c 6c fc 18 75 5d 43 ee a0 9e e9 4e 38 2d 26 b0
          bd b7 b7 3c 32 1b 01 00 d4 f0 3b 7f 35 58 94 cf
          33 2f 83 0e 71 0b 97 ce 98 c8 a8 4a bd 0b 94 81
          14 ad 17 6e 00 8d 33 bd 60 f9 82 b1 ff 37 c8 55
          97 97 a0 6e f4 f0 ef 61 c1 86 32 4e 2b 35 06 38
          36 06 90 7b 6a 7c 02 b0 f9 f6 15 7b 53 c8 67 e4
          b9 16 6c 76 7b 80 4d 46 a5 9b 52 16 cd e7 a4 e9
          90 40 c5 a4 04 33 22 5e e2 82 a1 b0 a0 6c 52 3e
          af 45 34 d7 f8 3f a1 15 5b 00 47 71 8c bc 54 6a
          0d 07 2b 04 b3 56 4e ea 1b 42 22 73 f5 48 27 1a
          0b b2 31 60 53 fa 76 99 19 55 eb d6 31 59 43 4e
          ce bb 4e 46 6d ae 5a 10 73 a6 72 76 27 09 7a 10
          49 e6 17 d9 1d 36 10 94 fa 68 f0 ff 77 98 71 30
          30 5b ea ba 2e da 04 df 99 7b 71 4d 6c 6f 2c 29
          a6 ad 5c b4 02 2b 02 70 9b
        ");
    sealed.extend(hex("ee ad 9d 67 89 0c bb 22 39 23 36 fe a1 85 1f 38"));
    let want = hex("
          49 6e 74 65 72 6e 65 74 2d 44 72 61 66 74 73 20
          61 72 65 20 64 72 61 66 74 20 64 6f 63 75 6d 65
          6e 74 73 20 76 61 6c 69 64 20 66 6f 72 20 61 20
          6d 61 78 69 6d 75 6d 20 6f 66 20 73 69 78 20 6d
          6f 6e 74 68 73 20 61 6e 64 20 6d 61 79 20 62 65
          20 75 70 64 61 74 65 64 2c 20 72 65 70 6c 61 63
          65 64 2c 20 6f 72 20 6f 62 73 6f 6c 65 74 65 64
          20 62 79 20 6f 74 68 65 72 20 64 6f 63 75 6d 65
          6e 74 73 20 61 74 20 61 6e 79 20 74 69 6d 65 2e
          20 49 74 20 69 73 20 69 6e 61 70 70 72 6f 70 72
          69 61 74 65 20 74 6f 20 75 73 65 20 49 6e 74 65
          72 6e 65 74 2d 44 72 61 66 74 73 20 61 73 20 72
          65 66 65 72 65 6e 63 65 20 6d 61 74 65 72 69 61
          6c 20 6f 72 20 74 6f 20 63 69 74 65 20 74 68 65
          6d 20 6f 74 68 65 72 20 74 68 61 6e 20 61 73 20
          2f e2 80 9c 77 6f 72 6b 20 69 6e 20 70 72 6f 67
          72 65 73 73 2e 2f e2 80 9d
        ");
    assert_eq!(
        aead::poly_key(&k, &n).to_vec(),
        hex("
          bd f0 4a a9 5c e4 de 89 95 b1 4b b6 a1 8f ec af
          26 47 8f 50 c0 54 f5 63 db c0 a2 1e 26 15 72 aa
        ",)
    );
    assert_eq!(aead::open(&k, &n, &aad, &sealed).unwrap(), want);
    // The same pouch with its last byte changed is refused whole.
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    assert!(aead::open(&k, &n, &aad, &sealed).is_err());
}
