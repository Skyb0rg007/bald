#!/usr/bin/env bash
# Build GNU ld 2.44, the reference the script-layout suites follow
# (BALD_REFERENCE_GNU_LD), and its x86_64-w64-mingw32 build, the MinGW
# reference the PE suites compare with (BALD_REFERENCE_MINGW_LD). Ubuntu
# 24.04's own ld and MinGW ld are 2.42 snapshots with different layout and
# export rules. Needs a C compiler, make, bison, flex, texinfo and curl.
#
#   scripts/build-gnu-ld.sh [PREFIX]
#
# Installs PREFIX/binutils-2.44/bin/ld and
# PREFIX/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld (default
# PREFIX /opt/bald-test) and prints both paths, one per line. Rerunning skips
# a build whose ld already exists.
set -euo pipefail

prefix=${1:-/opt/bald-test}
binutils=2.44
ld="$prefix/binutils-$binutils/bin/ld"
mingw="$prefix/binutils-$binutils-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"

if [ ! -x "$ld" ] || [ ! -x "$mingw" ]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  curl -fsSL "https://ftp.gnu.org/gnu/binutils/binutils-$binutils.tar.xz" | tar xJ -C "$work"
  # build <install prefix> <extra configure arguments...>
  build() {
    local dir
    dir=$(mktemp -d "$work/build.XXXXXX")
    (cd "$dir" &&
      "../binutils-$binutils/configure" --prefix="$1" "${@:2}" \
        --disable-gdb --disable-gdbserver --disable-sim --disable-gprofng \
        --disable-nls --disable-werror --without-zstd >/dev/null &&
      make -j"$(nproc)" all-ld >/dev/null &&
      make install-ld >/dev/null)
  }
  [ -x "$ld" ] || build "$prefix/binutils-$binutils"
  [ -x "$mingw" ] || build "$prefix/binutils-$binutils-x86_64-w64-mingw32" --target=x86_64-w64-mingw32
fi
echo "$ld"
echo "$mingw"
