//! pouch: a VPN built from scratch, one chapter at a time.
//!
//! A pouch is the sealed courier pouch that travels inside an ordinary
//! parcel: the post office reads the parcel's label, and nobody on the way
//! can open the pouch. Each chapter adds one module here.
//!
//! Learning code: not audited, not certified, never for real secrets.

// The TUN device (chapter 2) needs a few calls into the operating system
// (ioctl, connect), which Rust can only make in `unsafe` blocks. So unsafe
// code is denied everywhere, and only the `tun*` modules may say
// `#[allow(unsafe_code)]`, with a `// SAFETY:` comment on every block.
// code/tools/pouch-check.sh enforces both rules.
#![deny(unsafe_code)]

/// Chapter 1: an inner packet (IPv4 and UDP headers) built and read by
/// hand, so one UDP card can carry another.
pub mod packet;

/// Chapter 2: a network card made of software. Linux's `/dev/net/tun`.
pub mod tun_linux;

/// Chapter 2: the same on macOS, a utun, with its 4-byte family header.
pub mod tun_macos;

/// The TUN device for the system pouch is built on.
#[cfg(target_os = "linux")]
pub use tun_linux as tun;
#[cfg(target_os = "macos")]
pub use tun_macos as tun;

/// Chapter 3: ChaCha20, the keystream that hides (RFC 8439, 2.1-2.4);
/// chapter 10: four blocks at once.
pub mod chacha20;

/// Chapter 3: Poly1305, the one-time seal (RFC 8439, 2.5); chapter 10:
/// three 64-bit limbs, fed piece by piece.
pub mod poly1305;

/// Chapter 3: ChaCha20-Poly1305, the sealed pouch (RFC 8439, 2.8), and
/// the protocol's 12-byte nonce from a counter.
pub mod aead;

/// Chapter 4: BLAKE2s, the fingerprint machine (RFC 7693), and its keyed
/// mode, the protocol's Hash and Mac.
pub mod blake2s;

/// Chapter 4: HMAC (RFC 2104) over BLAKE2s, the protocol's Hmac.
pub mod hmac;

/// Chapter 4: the key stretcher, Kdf1, Kdf2 and Kdf3 (HKDF over
/// HMAC-BLAKE2s), the protocol's Kdf.
pub mod kdf;

/// Chapter 5: keys as text (base64, as `wg` writes them) and the source
/// of randomness: the OS, or a seeded one for the book's runs.
pub mod keys;

/// Chapter 5: the Noise IKpsk2 handshake: two running values, four key
/// agreements, the extra lock slot, and the two keys at the end.
pub mod noise;

/// Chapter 5: the protocol's first two letters on the wire: the 148-byte
/// initiation and the 92-byte response, indices and mac1.
pub mod messages;

/// Chapter 6: the everyday letters after the handshake (type 4): a
/// receiver index, a counter that is also the nonce, and the packet padded
/// to a multiple of 16 and sealed.
pub mod transport;

/// Chapter 6: the replay window (RFC 6479's ring of bits, 8,128 counters),
/// so a copied letter is refused and a late one accepted.
pub mod replay;

/// Chapter 7: the timers (a fresh handshake every 120 s, no key used past
/// 180 s, keepalives, retries with jitter) and the three key slots.
pub mod timers;

/// Chapter 8: XChaCha20-Poly1305: chapter 3's seal with a 24-byte random
/// nonce, through HChaCha20 (draft-irtf-cfrg-xchacha-03).
pub mod xchacha;

/// Chapter 8: cookies for a responder under load: mac2, the 64-byte
/// cookie reply, "under load", and a limit per source address.
pub mod cookie;

/// Chapter 9: cryptokey routing: each peer owns its AllowedIPs; the
/// longest prefix picks the peer going out and checks the source coming in.
pub mod routing;

/// Chapter 9: the config file, in the official tools' INI format.
pub mod config;

/// Chapter 11: STUN (RFC 8489): the Binding question "which address and
/// port did my letter arrive from?", its answer, and FINGERPRINT's CRC-32.
pub mod stun;

/// Chapter 12: hole punching: the meeting point's two lines of text and
/// the knocking habit.
pub mod punch;

/// Chapter 13: Tanvi's relay over TCP: frames with a length prefix, the
/// key check (a challenge and a proof), and trying the direct way again.
pub mod relay;

/// Chapter 14: the family register: invitations, the sealed talk with
/// the coordination server, the admin's approval tags, the rules and
/// each device's view of them.
pub mod coord;

/// Chapter 15: the extra lock slot filled every two minutes with a
/// secret from ML-KEM-768 (the vendored bedrock, used as a box).
pub mod pqpsk;

/// X25519 (RFC 7748), copied unchanged from the TLS book's veil
/// (pouch/NOTE.md). Chapter 5's handshake uses it for its three key
/// agreements.
pub mod x25519;

/// pouch's version: `0.N.0` at tag `chNN`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
