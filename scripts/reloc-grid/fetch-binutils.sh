#!/bin/sh
# Fetches GNU binutils 2.44 (Debian trixie .debs) for x86-64, aarch64 and
# riscv64 and extracts them into $RELOC_GRID_WORK/binutils-2.44 (default
# ${TMPDIR:-/tmp}/reloc-grid/binutils-2.44). No build, no root, ~35 MB.
# The grid uses that directory automatically when it exists; run the ld with
# LD_LIBRARY_PATH=<dir>/usr/lib/x86_64-linux-gnu (the grid does this).
set -eu
WORK=${RELOC_GRID_WORK:-${TMPDIR:-/tmp}/reloc-grid}
DEST=${1:-$WORK/binutils-2.44}
MIRROR=${DEBIAN_MIRROR:-https://deb.debian.org/debian}
V=2.44-3
DL=$(mktemp -d)
trap 'rm -rf "$DL"' EXIT
for p in binutils-x86-64-linux-gnu binutils-aarch64-linux-gnu binutils-riscv64-linux-gnu \
         libbinutils libctf0 libctf-nobfd0 libsframe1; do
  curl -fsS -o "$DL/$p.deb" "$MIRROR/pool/main/b/binutils/${p}_${V}_amd64.deb"
done
curl -fsS -o "$DL/libjansson4.deb" "$MIRROR/pool/main/j/jansson/libjansson4_2.14-2+b3_amd64.deb"
mkdir -p "$DEST"
for d in "$DL"/*.deb; do dpkg-deb -x "$d" "$DEST"; done
export LD_LIBRARY_PATH="$DEST/usr/lib/x86_64-linux-gnu"
for t in x86_64 aarch64 riscv64; do "$DEST/usr/bin/$t-linux-gnu-ld" --version | head -1; done
