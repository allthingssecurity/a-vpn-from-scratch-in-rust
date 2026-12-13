//! BLAKE2s's referees.
//! 1. RFC 7693 (November 2015), https://www.rfc-editor.org/rfc/rfc7693.txt
//!    (IETF test data): Appendix B's "abc", with the work vector v after
//!    every round, and Appendix E's self-test, the "grand hash" of 48
//!    fingerprints of many lengths, keyed and unkeyed.
//! 2. Keyed BLAKE2s, which the RFC gives no vector for: six lines of the
//!    BLAKE2 designers' reference answers, testvectors/blake2s-kat.txt in
//!    https://github.com/BLAKE2/BLAKE2 at commit ed1974e (file SHA-256
//!    a915b96f...922418; CC0). Key 00 01 02 ... 1f, input 00 01 02 ...

use pouch::blake2s::{self, Blake2s};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// RFC 7693, Appendix B: v[0..15] before round 1 (i=0) and after each of the
// ten rounds (i=1 to i=10), for "abc".
const TRACE: [[u32; 16]; 11] = [
    // i=0
    [
        0x6b08_e647,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527c,
        0x9b05_688c,
        0xe07c_2654,
        0x5be0_cd19,
    ],
    // i=1
    [
        0x16a3_242e,
        0xd7b5_e238,
        0xce8c_e24b,
        0x927a_ede1,
        0xa7b4_30d9,
        0x93a4_a14e,
        0xa44e_7c31,
        0x41d4_759b,
        0x95bf_33d3,
        0x9a99_c181,
        0x608a_3a6b,
        0xb666_383e,
        0x7a8d_d50f,
        0xbe37_8ed7,
        0x353d_1ee6,
        0x3bb4_4c6b,
    ],
    // i=2
    [
        0x3ae3_0fe3,
        0x0982_a96b,
        0xe881_85b4,
        0x3e33_9b16,
        0xf243_38cd,
        0x0e66_d326,
        0xe005_ed0c,
        0xd591_a277,
        0x180b_1f3a,
        0xfcf4_3914,
        0x30db_62d6,
        0x4847_831c,
        0x7f00_c58e,
        0xfb84_7886,
        0xc544_e836,
        0x524a_b0e2,
    ],
    // i=3
    [
        0x7a3b_e783,
        0x9975_46c1,
        0xd452_46df,
        0xedb5_f821,
        0x7f98_a742,
        0x10e8_64e2,
        0xd4ab_70d0,
        0xc63c_b1ab,
        0x6038_da9e,
        0x4145_94b0,
        0xf2c2_18b5,
        0x8da0_dcb7,
        0xd7cd_7af5,
        0xab49_09df,
        0x8503_1a52,
        0xc4ed_fc98,
    ],
    // i=4
    [
        0x2a8b_8cb7,
        0x1aca_82b2,
        0x1404_5d7f,
        0xcc72_58ed,
        0x383c_f67c,
        0xe090_e7f9,
        0x3025_d276,
        0x57d0_4de4,
        0x994b_acf0,
        0xf098_2759,
        0xf17e_e300,
        0xd48f_c2d5,
        0xdc85_4c10,
        0x5238_98a9,
        0xc03a_0f89,
        0x47d6_cd88,
    ],
    // i=5
    [
        0xc4aa_2ddb,
        0x1113_43a3,
        0xd54a_700a,
        0x574a_00a9,
        0x857d_5a48,
        0xb1e1_1989,
        0x6f5c_52df,
        0xdd2c_53a3,
        0x678e_5f8e,
        0x9718_d4e9,
        0x622c_b684,
        0x9297_6076,
        0x0e41_a517,
        0x359d_c2be,
        0x87a8_7ddd,
        0x643f_9cec,
    ],
    // i=6
    [
        0x3453_921c,
        0xd759_5ee1,
        0x592e_776d,
        0x3ed6_a974,
        0x4d99_7cb3,
        0xde92_12c3,
        0x35ad_f5c9,
        0x9916_fd65,
        0x9656_2e89,
        0x4ead_0792,
        0xebfc_2712,
        0x2385_f5b2,
        0xf346_00fb,
        0xd7bc_20fb,
        0xeb45_2a7b,
        0xece1_aa40,
    ],
    // i=7
    [
        0xbe85_1b2d,
        0xa85f_6358,
        0x81e6_fc3b,
        0x0bb2_8000,
        0xfa55_a33a,
        0x87be_1fad,
        0x4119_370f,
        0x1e22_61aa,
        0xa131_8fd3,
        0xf432_9816,
        0x0717_83c2,
        0x6e53_6a8d,
        0x9a81_a601,
        0xe7ec_80f1,
        0xacc0_9948,
        0xf849_a584,
    ],
    // i=8
    [
        0x07e5_b85a,
        0x069c_c164,
        0xf9de_3141,
        0xa56f_4680,
        0x9e44_0ad2,
        0x9ab6_59ea,
        0x3c84_b971,
        0x21db_d9cf,
        0x4669_9f8c,
        0x7652_57ec,
        0xaf1d_998c,
        0x75e4_c3b6,
        0x5238_78dc,
        0x3071_5015,
        0x397f_ee81,
        0x4f1f_a799,
    ],
    // i=9
    [
        0x4351_48c4,
        0xa5aa_2d11,
        0x4b35_4173,
        0xd543_bc9e,
        0xbda2_591c,
        0xbf1d_2569,
        0x4fcb_3120,
        0x707a_da48,
        0x565b_3fde,
        0x32c9_c916,
        0xeaf4_a1ab,
        0xb101_8f28,
        0x8078_d978,
        0x68ad_e4b5,
        0x9778_fda3,
        0x2863_b92e,
    ],
    // i=10
    [
        0xd9c9_94aa,
        0xcfec_3aa6,
        0x700d_0ab2,
        0x2c38_670e,
        0xaf6a_1f66,
        0x1d02_3ef3,
        0x1d9e_c27d,
        0x9453_57a5,
        0x3e9f_febd,
        0x969f_e811,
        0xef48_5e21,
        0xa632_797a,
        0xdeef_082e,
        0xaf3d_80e1,
        0x4e86_829b,
        0x4dea_fd3a,
    ],
];

#[test]
fn appendix_b_abc_round_by_round() {
    let mut block = [0u8; 64];
    block[..3].copy_from_slice(b"abc");
    let m = blake2s::words(&block);
    assert_eq!(m[0], 0x0063_6261); // "abc", lowest byte first
    let mut h = blake2s::IV;
    h[0] ^= 0x0101_0020; // unkeyed, 32 bytes out
    let mut v = blake2s::start_vector(&h, 3, true);
    assert_eq!(v, TRACE[0]);
    for i in 0..10 {
        blake2s::round(&mut v, &m, i);
        assert_eq!(v, TRACE[i + 1], "after round {}", i + 1);
    }
}

#[test]
fn appendix_b_abc() {
    let want = hex("50 8C 5E 8C 32 7C 14 E2 E1 A7 2B A3 4E EB 45 2F
                    37 45 8B 20 9E D6 3A 29 4D 99 9B 4C 86 67 59 82");
    assert_eq!(blake2s::hash(b"abc").to_vec(), want);
}

/// Appendix E's selftest_seq: a Fibonacci-like generator, so the test
/// needs no input files.
fn selftest_seq(len: usize, seed: u32) -> Vec<u8> {
    let mut a = 0xdead_4badu32.wrapping_mul(seed);
    let mut b = 1u32;
    (0..len)
        .map(|_| {
            let t = a.wrapping_add(b);
            a = b;
            b = t;
            (t >> 24) as u8
        })
        .collect()
}

#[test]
fn appendix_e_grand_hash() {
    let mut grand = Blake2s::new(32);
    for out_len in [16, 20, 28, 32] {
        for in_len in [0, 3, 64, 65, 255, 1024] {
            let input = selftest_seq(in_len, in_len as u32);
            grand.update(&blake2s::keyed(&[], &input, out_len));
            let key = selftest_seq(out_len, out_len as u32);
            grand.update(&blake2s::keyed(&key, &input, out_len));
        }
    }
    let want = hex("6A 41 1F 08 CE 25 AD CD FB 02 AB A6 41 45 1C EC
                    53 C5 98 B2 4F 4F C7 87 FB DC 88 79 7F 4C 1D FE");
    assert_eq!(grand.finish(), want);
}

#[test]
fn reference_kat_keyed() {
    let key: Vec<u8> = (0..32).collect();
    for (len, want) in [
        (
            0,
            "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
        ),
        (
            1,
            "40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1",
        ),
        (
            63,
            "c65382513f07460da39833cb666c5ed82e61b9e998f4b0c4287cee56c3cc9bcd",
        ),
        (
            64,
            "8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4",
        ),
        (
            65,
            "21fe0ceb0052be7fb0f004187cacd7de67fa6eb0938d927677f2398c132317a8",
        ),
        (
            255,
            "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd",
        ),
    ] {
        let input: Vec<u8> = (0..len).map(|i| i as u8).collect();
        assert_eq!(blake2s::keyed(&key, &input, 32), hex(want), "{len}");
    }
}
