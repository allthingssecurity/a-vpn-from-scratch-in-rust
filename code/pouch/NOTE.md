# pouch/src/x25519.rs, copied

`src/x25519.rs` is X25519 (RFC 7748) from the book "TLS from Scratch in
Rust" (by the same author, MIT licence): the TLS book's repository at
commit 82b8016f702d8271c13612243f05c83e9b491709, file
`code/veil/veil/src/x25519.rs` (crate `veil` 0.12.0). The file starts
with a three-line comment saying so; below that comment it is
byte-identical to the TLS book's file, tests included (RFC 7748's section
5.2 and 6.1 vectors; the million-iteration test is `#[ignore]`d, run it
with `cargo test --release -p pouch -- --ignored`). It is the same file
the PQ book copied into its `code/veil/`.

It has no dependencies (std only) and no `unsafe`. pouch uses it from
chapter 5: the handshake's three key agreements (the ephemeral with the
static, the statics with each other, the ephemerals with each other).
Chapter 5 teaches it again from zero, with a picture and tiny numbers, so
the reader needs no other book.

Rule for writers: the file is read only. `cargo fmt -p pouch` leaves it
unchanged (checked when it was copied); if a later rustfmt ever disagrees,
the formatting is not "fixed" here.
