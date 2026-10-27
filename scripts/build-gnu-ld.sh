#!/usr/bin/env bash
# Build GNU ld 2.44, the reference the script-layout suites follow
# (BALD_REFERENCE_GNU_LD); Ubuntu 24.04's own ld is 2.42 and has different
# layout rules. Needs a C compiler, make, bison, flex, texinfo and curl.
#
#   scripts/build-gnu-ld.sh [PREFIX]
#
# Installs PREFIX/binutils-2.44/bin/ld (default PREFIX /opt/bald-test) and
# prints its path. Rerunning skips the build when that ld already exists.
set -euo pipefail

prefix=${1:-/opt/bald-test}
binutils=2.44
ld="$prefix/binutils-$binutils/bin/ld"

if [ ! -x "$ld" ]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  curl -fsSL "https://ftp.gnu.org/gnu/binutils/binutils-$binutils.tar.xz" | tar xJ -C "$work"
  mkdir "$work/build"
  (cd "$work/build" &&
    "../binutils-$binutils/configure" --prefix="$prefix/binutils-$binutils" \
      --disable-gdb --disable-gdbserver --disable-sim --disable-gprofng \
      --disable-nls --disable-werror --without-zstd >/dev/null &&
    make -j"$(nproc)" all-ld >/dev/null &&
    make install-ld >/dev/null)
fi
echo "$ld"
