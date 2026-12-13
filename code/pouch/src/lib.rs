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

/// X25519 (RFC 7748), copied unchanged from the TLS book's veil
/// (pouch/NOTE.md). Chapter 5's handshake uses it for its three key
/// agreements.
pub mod x25519;

/// pouch's version: `0.N.0` at tag `chNN`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
