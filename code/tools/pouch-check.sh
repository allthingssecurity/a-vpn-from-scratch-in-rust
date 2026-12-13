#!/bin/sh
# Builds pouch the way every chapter must leave it: formatted, no warnings,
# clippy clean, tests passing, no dependency but the ones the book allows,
# and unsafe code only in the TUN modules. Niced, 2 jobs, so the Mac stays
# responsive.
#   sh code/tools/pouch-check.sh
# vendor/veil and vendor/bedrock are copied and read only (vendor/NOTE.md):
# they are built and tested, never reformatted or linted.
# Adapted from the PQ book's code/tools/bedrock-check.sh.
set -e
CODE=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$CODE/lab/env.sh" ] && . "$CODE/lab/env.sh"
cd "$CODE"
nice -n 19 cargo fmt --check -p pouch
RUSTFLAGS="-D warnings" nice -n 19 cargo build -q -j 2
nice -n 19 cargo clippy -q -j 2 -p pouch --all-targets -- -D warnings
nice -n 19 cargo test -q -j 2
# From scratch (WRITERS.md): pouch's normal dependencies are libc (from
# chapter 2, for the TUN device) and the vendored bedrock and veil (from
# chapter 15), or nothing. No crypto crates, no other crates at all.
DEPS=$(nice -n 19 cargo tree -q -p pouch -e normal --prefix none |
  sed 's/ .*//' | sort -u |
  grep -v -x -e pouch -e libc -e bedrock -e veil || true)
if [ -n "$DEPS" ]; then
  echo "pouch-check: pouch depends on crates the book does not allow: $DEPS" >&2
  exit 1
fi
grep -q '^#!\[deny(unsafe_code)\]' pouch/src/lib.rs || {
  echo "pouch-check: pouch/src/lib.rs lost #![deny(unsafe_code)]" >&2
  exit 1
}
# Unsafe code is allowed only in the TUN modules (src/tun*.rs or src/tun/).
BAD=$(grep -rlE '^[[:space:]]*#!?\[allow\([^]]*unsafe_code' pouch/src |
  grep -v -e '^pouch/src/tun[^/]*\.rs$' -e '^pouch/src/tun/' || true)
if [ -n "$BAD" ]; then
  echo "pouch-check: allow(unsafe_code) outside the TUN modules: $BAD" >&2
  exit 1
fi
echo "pouch: builds clean, no dependency the book does not allow ($(rustc --version))"
