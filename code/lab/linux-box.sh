#!/bin/sh
# The lab VM, pouch-lab: one small Lima VM on the Mac (Ubuntu 26.04 arm64,
# 2 CPUs, 4 GiB, 12 GiB disk) with the Linux kernel's own WireGuard as the
# book's main referee, wireguard-go as the second, and Rust through rustup.
# Every NAT, mesh and relay chapter runs inside it, with network namespaces
# standing in for homes, routers and the internet (OUTLINE.md, Decisions).
# It also stands in for a reader's Linux machine when chapters are verified
# (VERIFY.md).
#
#   create   make the VM with the lab probe's fixes, start it, install the
#            base tools and Rust, and the kernel referee (wireguard-tools and
#            the AppArmor override); print versions
#   setup    run the base and referee install again (safe to repeat)
#   referee  only the kernel referee part (wireguard-tools, AppArmor)
#   wggo     build wireguard-go at the pinned commit inside the VM
#   run DIR CMD...
#            copy DIR (a chapter's worktree) to the VM's own disk and run CMD
#            there, e.g. linux-box.sh run ../vpn-book-ch05 code/ch05-handshake/run.sh
#   shell    log in;  start | stop | delete | status
#   --dry-run (first argument) prints the commands instead of running them.
#
# The two fixes from research/lab-probe.md:
#   - Lima forwards guest ports to the Mac by default. The book's peers
#     listen on UDP, and the probe saw a TCP-only ignore rule still forward
#     UDP (5353). So: ignore every guest port, TCP and UDP, on 0.0.0.0 and
#     127.0.0.1 (chapter 1 found a "proto": "udp" rule alone is not enough).
#   - Ubuntu 26.04's AppArmor profile for `wg` blocks userspace peers'
#     sockets: inside-lab-vm-setup.sh writes /etc/apparmor.d/local/wg.
# Plus one network card the Mac can reach (Lima's vzNAT, no root on the Mac),
# for chapter 1's first UDP packet from the Mac to the VM (BOX_NETWORK in
# env.sh; empty leaves it out).
#
# limactl runs niced and the VM has 2 CPUs, so the Mac stays responsive. Stop
# the VM when you are done. It never touches any other Lima instance, and it
# refuses to act on `vmm` (BOX_NEVER in env.sh).
# Usage: linux-box.sh [--dry-run] create|setup|referee|wggo|run DIR CMD...|shell|start|stop|delete|status
LAB=$(cd "$(dirname "$0")" && pwd)
. "$LAB/env.sh"
DRY=
[ "${1:-}" = "--dry-run" ] && { DRY=1; shift; }
CMD=${1:-}
[ -n "$CMD" ] && shift
usage() { sed -n 's/^# Usage: //p' "$0"; exit 1; }
for never in $BOX_NEVER; do
  [ "$BOX" = "$never" ] && { echo "linux-box: refusing to touch the Lima instance '$BOX'" >&2; exit 1; }
done
run() {
  if [ -n "$DRY" ]; then echo "would run: $*"; else "$@"; fi
}
L() { run nice -n 10 "$LIMACTL" "$@"; }
# in_box PARTS: the inside script, from the read-only mount of code/lab/.
in_box() {
  L shell --workdir / "$BOX" env RUST="$RUST" WG_GO_REPO="$WG_GO_REPO" \
    WG_GO_COMMIT="$WG_GO_COMMIT" WG_APPARMOR_DAC="${WG_APPARMOR_DAC:-0}" \
    sh "$LAB/inside-lab-vm-setup.sh" "$@"
}
exists() { "$LIMACTL" list -q 2>/dev/null | grep -qx "$BOX"; }
# Lima 2.2 still forwarded UDP with the probe's two rules (no guestIP, one
# "proto": "udp"): a listener on the VM's 0.0.0.0:7701 appeared on the Mac's
# 127.0.0.1:7701 (results/raw/warstories-ch01.md). Lima's own documented
# form, one rule for guestIP 0.0.0.0 and one for 127.0.0.1, both "any",
# turns forwarding off: its log says "TCP (except for SSH) and UDP port
# forwarding is disabled".
FORWARDS='.portForwards = [{"guestIP": "0.0.0.0", "guestPortRange": [1, 65535], "proto": "any", "ignore": true}, {"guestIP": "127.0.0.1", "guestPortRange": [1, 65535], "proto": "any", "ignore": true}]'
case $CMD in
  create)
    if exists; then
      echo "$BOX exists already: linux-box.sh start, or setup to reinstall"
    else
      # Only the lab folder is mounted (read-only, for the setup script);
      # chapter code is copied in with `run`, so the VM builds on its own
      # disk. No containerd: the book never uses it.
      set -- --name="$BOX" --cpus="$BOX_CPUS" --memory="$BOX_MEMORY" \
        --disk="$BOX_DISK" --mount-only "$LAB" --containerd=none \
        --set "$FORWARDS"
      [ -n "$BOX_NETWORK" ] && set -- "$@" --network="$BOX_NETWORK"
      L create "$@" --tty=false "$BOX_TEMPLATE" || exit 1
    fi
    L start "$BOX" || exit 1
    in_box base referee versions
    ;;
  setup) in_box base referee versions ;;
  referee) in_box referee versions ;;
  wggo) in_box wggo versions ;;
  run)
    DIR=${1:-}
    [ -n "$DIR" ] && [ -d "$DIR" ] && [ $# -ge 2 ] || usage
    shift
    # An absolute path first: `run .` would otherwise name the copy "."
    # and spill the checkout straight into ~/work (chapter 1 found it).
    DIR=$(cd "$DIR" && pwd)
    NAME=$(basename "$DIR")
    L shell --workdir / "$BOX" sh -c "rm -rf \"\$HOME/work/$NAME\" && mkdir -p \"\$HOME/work\"" || exit 1
    L copy -r "$DIR" "$BOX:work/$NAME" || exit 1
    L shell --workdir / "$BOX" sh -c "cd \"\$HOME/work/$NAME\" && . \"\$HOME/.cargo/env\" && $*"
    ;;
  shell) L shell "$BOX" ;;
  start) L start "$BOX" ;;
  stop) L stop "$BOX" ;;
  delete) L delete -f "$BOX" ;;
  status) L list ;;
  *) usage ;;
esac
