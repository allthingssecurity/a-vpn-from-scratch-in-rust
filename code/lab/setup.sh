#!/bin/sh
# Sets up the book's lab, in parts. Nothing here uses sudo on the Mac: the
# only Mac commands that ever need it are the ones that create a network
# card (a utun), and the chapters name each one (WRITERS.md, The lab).
#
#   mac       checks the Mac's tools: git, python3 (3.9 or newer), Rust
#             through rustup, limactl (Lima 2.2 or newer), and Homebrew's
#             wireguard-tools (the official `wg`, and wireguard-go, the
#             second referee). It installs nothing; it prints the one
#             command that would.
#   vm        creates the lab VM pouch-lab (linux-box.sh create): Ubuntu
#             26.04, 2 CPUs, 4 GiB, Lima's port forwarding off for TCP and
#             UDP, a vzNAT card the Mac can reach, then the base tools, Rust
#             and the kernel referee inside it (research/lab-probe.md §9)
#   referee   inside the VM: wireguard-tools from apt, a check that the
#             kernel's WireGuard loads, and the AppArmor override for `wg`
#   wggo      inside the VM: wireguard-go built at the pinned commit
#   acvp      chapter 15 only: NIST's two ML-KEM ACVP files (commit c719d09,
#             about 3 MB) into code/lab/acvp/, each checked against
#             code/lab/acvp.sha256 (vendor/bedrock's tests read them)
#
#   sh code/lab/setup.sh                     # mac
#   sh code/lab/setup.sh vm referee wggo     # the VM, step by step
#   sh code/lab/setup.sh --dry-run vm        # print what it would do
#
# Safe to repeat. Every version, URL and commit comes from env.sh. Works in a
# git checkout, a writer's worktree and a ZIP download, under bash, zsh or
# dash. The VM is made once per machine (chapters 1 and 2) and then kept,
# stopped when idle; it never touches the Lima instance `vmm`.
#
# Adapted from the PQ book's code/lab/setup.sh (bedrock, commit 1d0ccf0).
set -e
LAB=$(cd "$(dirname "$0")" && pwd)
. "$LAB/env.sh"
DRY=
[ "${1:-}" = "--dry-run" ] && { DRY=--dry-run; shift; }

say() { echo "setup: $*"; }
die() { echo "setup: error: $*" >&2; exit 1; }

# version_ge HAVE WANT: true when dotted version HAVE >= WANT.
version_ge() {
  awk -v h="$1" -v w="$2" 'BEGIN {
    n = split(h, a, "."); m = split(w, b, ".");
    for (i = 1; i <= (n > m ? n : m); i++) {
      x = a[i] + 0; y = b[i] + 0;
      if (x > y) exit 0; if (x < y) exit 1;
    }
    exit 0 }'
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}

# fetch URL FILE SHA256: download unless FILE is there with the right hash;
# a file that does not match is never kept.
fetch() {
  if [ -f "$2" ] && [ "$(sha256_of "$2")" = "$3" ]; then
    say "ok      ${2#"$BOOK"/} (sha256 checked)"
    return
  fi
  if [ -n "$DRY" ]; then echo "would fetch: $1"; return; fi
  command -v curl >/dev/null 2>&1 || die "no curl"
  mkdir -p "$(dirname "$2")"
  say "fetch   $1"
  nice -n 10 curl -fsSL --retry 3 --retry-delay 2 -o "$2.part" "$1" || {
    rm -f "$2.part"
    die "download failed: $1"
  }
  got=$(sha256_of "$2.part")
  if [ "$got" != "$3" ]; then
    rm -f "$2.part"
    die "$1: sha256 is $got, expected $3"
  fi
  mv "$2.part" "$2"
  say "ok      ${2#"$BOOK"/} (sha256 checked)"
}

setup_acvp() {
  [ "$(sha256_of "$LAB/acvp.sha256")" = "$ACVP_MANIFEST_SHA256" ] ||
    die "code/lab/acvp.sha256 is not the list env.sh pins"
  while read -r sum path; do
    [ -n "$sum" ] || continue
    fetch "$ACVP_RAW/$path" "$ACVP_DIR/$path" "$sum"
  done <"$LAB/acvp.sha256"
}

setup_mac() {
  missing=
  command -v git >/dev/null 2>&1 && say "ok      $(git --version)" ||
    { say "missing git"; missing="$missing git"; }
  if command -v python3 >/dev/null 2>&1; then
    pv=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
    version_ge "$pv" "$PYTHON_MIN" && say "ok      python3 $pv" ||
      { say "python3 $pv is older than $PYTHON_MIN"; missing="$missing python3"; }
  else
    say "missing python3"; missing="$missing python3"
  fi
  if command -v rustup >/dev/null 2>&1; then
    # rust-toolchain.toml in code/ names the version; rustup fetches it on
    # the first cargo command there.
    say "ok      rustup ($(rustup --version 2>/dev/null | head -n 1)); code/ pins Rust $RUST"
  else
    say "missing rustup: https://rustup.rs (the book's Before you start)"; missing="$missing rustup"
  fi
  if command -v limactl >/dev/null 2>&1; then
    lv=$(limactl --version | awk '{ print $NF }')
    version_ge "$lv" "$LIMA_VERSION" && say "ok      limactl $lv" ||
      { say "limactl $lv is older than $LIMA_VERSION"; missing="$missing lima"; }
  else
    say "missing limactl"; missing="$missing lima"
  fi
  if command -v wg >/dev/null 2>&1 && command -v wireguard-go >/dev/null 2>&1; then
    say "ok      $(wg --version | awk '{ print $1, $2 }'), $(wireguard-go --version | head -n 1 | awk '{ print $1, $2 }')"
  else
    say "missing wg or wireguard-go"; missing="$missing wireguard-tools"
  fi
  if [ -n "$missing" ]; then
    case $(uname -s) in
      Darwin) die "install with Homebrew:$(echo "$missing" | sed 's/ python3//; s/ rustup//; s/ git//') (rustup from https://rustup.rs; git and python3 come with the Xcode command line tools)" ;;
      *) die "install:$missing (apt: git python3 wireguard-tools; rustup from https://rustup.rs)" ;;
    esac
  fi
}

ALL="mac"
PARTS=${*:-$ALL}
for part in $PARTS; do
  case $part in
    mac) setup_mac ;;
    vm) sh "$LAB/linux-box.sh" $DRY create ;;
    referee) sh "$LAB/linux-box.sh" $DRY referee ;;
    wggo) sh "$LAB/linux-box.sh" $DRY wggo ;;
    acvp) setup_acvp ;;
    *) die "unknown part '$part' (mac vm referee wggo acvp)" ;;
  esac
done
say "done: $PARTS"
