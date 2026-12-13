# vendor/: ML-KEM, copied for chapter 15

Two small crates, copied unchanged from the author's earlier books (MIT
licence, the author's own code), so that chapter 15 can fill the
pre-shared-key slot with a fresh ML-KEM secret every two minutes. Only
what ML-KEM needs is here. Nothing in pouch depends on them until
chapter 15 (code/tools/pouch-check.sh allows the dependency from then
on). Both crates are read only: built and tested, never reformatted or
linted; a writer who needs something different says so in the chapter.

Every copied file starts with a three-line comment naming its source
repository, commit and path; below that comment it is byte-identical to
the source file, except `tests/mlkem_acvp.rs` (its comment says so): when
ACVP_DIR is unset it looks in `code/lab/acvp` (the copy's own path was one
folder short), and when the files are missing it fails instead of passing
with no case checked (`ACVP_SKIP=1` skips it on purpose). The only files written for this book are the two
`Cargo.toml` files and the two `src/lib.rs` files, which declare just
these modules.

## vendor/bedrock (crate `bedrock` 0.16.0)

From the book "Post-Quantum Cryptography from Scratch in Rust", its
repository at commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
`code/bedrock/src/` (same file names).

| File | Lines | What it is |
|---|---|---|
| `src/mlkem.rs` | 397 | ML-KEM (FIPS 203): KeyGen, Encaps, Decaps, the input checks, implicit rejection |
| `src/kpke.rs` | 435 | K-PKE, the encryption inside ML-KEM, and its byte formats |
| `src/sample.rs` | 403 | the samplers: uniform numbers on the 3329-hour clock, and small noise |
| `src/sha3.rs` | 366 | SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202) |
| `src/turboshake.rs` | 344 | the Keccak sponge (itself copied from the MPC book's huddle, commit 194d258) |
| `src/ntt.rs` | 475 | the NTT, for fast polynomial multiplication |
| `src/ring.rs` | 379 | polynomials that wrap around (x^256 + 1 on the clock) |
| `src/regev.rs` | 426 | the clock helpers (`nearer`, `signed`, `Spinner`) that ring, ntt and sample use |
| `src/json.rs` | 241 | hex and JSON reading (itself copied from huddle), for the ACVP test |
| `tests/mlkem_acvp.rs` | 116 | NIST's ACVP referee: all 75 keyGen and 165 encapDecap tests, byte for byte |

Line counts include the three-line provenance comment and its blank line.
The modules' own unit tests (53) run with every `cargo test`.

## vendor/veil (crate `veil` 0.12.0, two modules)

From the book "TLS from Scratch in Rust", its repository at commit
82b8016f702d8271c13612243f05c83e9b491709, `code/veil/veil/src/` (the
same copies the PQ book holds in its `code/veil/src/`).

| File | Lines | What bedrock uses it for |
|---|---|---|
| `src/ct.rs` | 37 | the constant-time byte compare in ML-KEM's re-encryption check |
| `src/random.rs` | 36 | random bytes from the OS (`/dev/urandom`) for real keys |

## How to test

    cd code && nice -n 19 cargo test -j 2 -p bedrock -p veil

The ACVP test reads NIST's files from `ACVP_DIR`, or else from
`code/lab/acvp`. Without them it fails and prints how to fetch them
(`ACVP_SKIP=1` skips it on purpose). So fetch them first:

    sh code/lab/setup.sh acvp        # NIST's two ML-KEM files, commit c719d09,
                                     # into code/lab/acvp/, sha256-checked
    sh code/tools/pouch-check.sh     # sources code/lab/env.sh, which exports
                                     # ACVP_DIR=code/lab/acvp

or by hand, `cargo test --release -p bedrock --test mlkem_acvp` from
`code/`. When the scaffold was made (2026-12-13)
it passed all 75 keyGen and 165 encapDecap cases byte for byte against
the PQ book's copies of those files (the same hashes as
`code/lab/acvp.sha256`).
