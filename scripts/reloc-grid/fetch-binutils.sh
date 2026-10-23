#!/bin/sh
# Fetches GNU binutils 2.44 (Debian trixie .debs) for every grid
# architecture and extracts them into $RELOC_GRID_WORK/binutils-2.44
# (default ${TMPDIR:-/tmp}/reloc-grid/binutils-2.44). No build, no root.
# The grid uses that directory automatically when it exists; run the ld with
# LD_LIBRARY_PATH=<dir>/usr/lib/x86_64-linux-gnu (the grid does this).
#
# It also fetches Debian trixie's cross glibc (libc6-<arch>-cross, glibc
# 2.41) for the qemu architectures whose sysroot the host lacks, into
# $RELOC_GRID_WORK/sysroots (usr/<triple>, with lib64 -> lib so that the
# loaders named /lib64/... resolve under QEMU_LD_PREFIX). i386 uses the
# host's multiarch glibc. Skip this part with RELOC_GRID_NO_SYSROOTS=1.
set -eu
WORK=${RELOC_GRID_WORK:-${TMPDIR:-/tmp}/reloc-grid}
DEST=${1:-$WORK/binutils-2.44}
MIRROR=${DEBIAN_MIRROR:-https://deb.debian.org/debian}
V=2.44-3
DL=$(mktemp -d)
trap 'rm -rf "$DL"' EXIT
# RELOC_GRID_TRIPLES narrows the set (say, to the later big-endian ones).
TRIPLES=${RELOC_GRID_TRIPLES:-"x86-64-linux-gnu aarch64-linux-gnu riscv64-linux-gnu i686-linux-gnu \
  arm-linux-gnueabihf powerpc64le-linux-gnu powerpc64-linux-gnu loongarch64-linux-gnu \
  s390x-linux-gnu sparc64-linux-gnu powerpc-linux-gnu m68k-linux-gnu sh4-linux-gnu"}
for t in $TRIPLES; do
  curl -fsS -o "$DL/binutils-$t.deb" "$MIRROR/pool/main/b/binutils/binutils-${t}_${V}_amd64.deb"
done
for p in libbinutils libctf0 libctf-nobfd0 libsframe1; do
  curl -fsS -o "$DL/$p.deb" "$MIRROR/pool/main/b/binutils/${p}_${V}_amd64.deb"
done
curl -fsS -o "$DL/libjansson4.deb" "$MIRROR/pool/main/j/jansson/libjansson4_2.14-2+b3_amd64.deb"
mkdir -p "$DEST"
for d in "$DL"/*.deb; do dpkg-deb -x "$d" "$DEST"; done
rm -f "$DL"/*.deb
# The cross packages' documentation is not needed.
rm -rf "$DEST/usr/share/doc" "$DEST/usr/share/man" "$DEST/usr/share/info" "$DEST/usr/share/locale"
export LD_LIBRARY_PATH="$DEST/usr/lib/x86_64-linux-gnu"
for t in $TRIPLES; do
  t=$(echo "$t" | sed 's/^x86-64/x86_64/')
  "$DEST/usr/bin/$t-ld" --version | head -1 | sed "s/^/$t: /"
done

[ "${RELOC_GRID_NO_SYSROOTS:-0}" = 1 ] && exit 0
GLIBC=2.41-11cross1
SYS=$WORK/sysroots
mkdir -p "$SYS"
for spec in armhf:cross-toolchain-base:arm-linux-gnueabihf \
            ppc64el:cross-toolchain-base:powerpc64le-linux-gnu \
            ppc64:cross-toolchain-base-ports:powerpc64-linux-gnu \
            loong64:cross-toolchain-base-ports:loongarch64-linux-gnu \
            s390x:cross-toolchain-base:s390x-linux-gnu \
            sparc64:cross-toolchain-base-ports:sparc64-linux-gnu \
            powerpc:cross-toolchain-base-ports:powerpc-linux-gnu \
            m68k:cross-toolchain-base-ports:m68k-linux-gnu \
            sh4:cross-toolchain-base-ports:sh4-linux-gnu; do
  a=${spec%%:*}; rest=${spec#*:}; src=${rest%%:*}; triple=${rest#*:}
  [ -e "/usr/$triple/lib/libc.so.6" ] && continue  # the host has it
  [ -e "$SYS/usr/$triple/lib/libc.so.6" ] && continue  # fetched before
  case " $TRIPLES " in *" $triple "*) ;; *) continue ;; esac  # not asked for
  curl -fsS -o "$DL/libc6-$a-cross.deb" "$MIRROR/pool/main/c/$src/libc6-$a-cross_${GLIBC}_all.deb"
  dpkg-deb -x "$DL/libc6-$a-cross.deb" "$SYS"
  rm -f "$DL/libc6-$a-cross.deb"
  [ -e "$SYS/usr/$triple/lib64" ] || ln -s lib "$SYS/usr/$triple/lib64"
  # sparc64 keeps its loader in lib64 and libc in lib: make both reachable
  # from either (the grid links $sysroot/lib/<loader>; the loader searches lib64).
  if [ ! -L "$SYS/usr/$triple/lib64" ]; then
    for f in "$SYS/usr/$triple/lib64"/*; do
      [ -e "$SYS/usr/$triple/lib/${f##*/}" ] || ln -s "../lib64/${f##*/}" "$SYS/usr/$triple/lib/"
    done
    for f in "$SYS/usr/$triple/lib"/*.so*; do
      [ -e "$SYS/usr/$triple/lib64/${f##*/}" ] || ln -s "../lib/${f##*/}" "$SYS/usr/$triple/lib64/"
    done
  fi
  echo "sysroot: $SYS/usr/$triple"
done
rm -rf "$SYS/usr/share"
