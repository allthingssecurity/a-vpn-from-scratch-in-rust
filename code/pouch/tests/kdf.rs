//! The protocol's Kdf against wireguard-go's own answers:
//! device/kdf_test.go at commit b3bc704ef0ee21a36298601a9e1e5ff90377ac52
//! (https://github.com/WireGuard/wireguard-go, MIT; test values only).
//! wireguard-go names the outputs t0, t1, t2; they are the whitepaper's
//! τ1, τ2, τ3 (its τ0 is the extracted secret, never handed out).
//! Then the trap (research/facts.md, trap 3): the same recipe built on
//! keyed BLAKE2s instead of HMAC gives other bytes.

use pouch::{blake2s, hmac, kdf};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// (key, input, t0, t1, t2), as in kdf_test.go.
const GO: [(&str, &str, &str, &str, &str); 3] = [
    (
        "746573742d6b6579",
        "746573742d696e707574",
        "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
        "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
        "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
    ),
    (
        "776972656775617264",
        "776972656775617264",
        "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
        "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
        "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
    ),
    (
        "",
        "",
        "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
        "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
        "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
    ),
];

#[test]
fn wireguard_go_kdf3_kdf2_kdf1() {
    for (k, i, t0, t1, t2) in GO {
        let (key, input) = (hex(k), hex(i));
        let (a, b, c) = kdf::kdf3(&key, &input);
        assert_eq!(
            (a.to_vec(), b.to_vec(), c.to_vec()),
            (hex(t0), hex(t1), hex(t2))
        );
        let (a, b) = kdf::kdf2(&key, &input);
        assert_eq!((a.to_vec(), b.to_vec()), (hex(t0), hex(t1)));
        assert_eq!(kdf::kdf1(&key, &input).to_vec(), hex(t0));
    }
}

/// The same extract-then-expand, with keyed BLAKE2s where HMAC belongs.
fn kdf1_keyed_blake2s(key: &[u8], input: &[u8]) -> Vec<u8> {
    let t0 = blake2s::keyed(key, input, 32);
    blake2s::keyed(&t0, &[1], 32)
}

#[test]
fn the_trap_keyed_blake2s_is_not_hmac() {
    for (k, i, t0, _, _) in GO.iter().take(2) {
        let (key, input) = (hex(k), hex(i));
        assert_ne!(kdf1_keyed_blake2s(&key, &input), hex(t0));
        assert_ne!(
            blake2s::keyed(&key, &input, 32),
            hmac::hmac(&key, &input).to_vec()
        );
    }
}
