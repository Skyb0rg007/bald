#!/usr/bin/env bash
# Build GNU ld 2.44, the reference the script-layout suites follow
# (BALD_REFERENCE_GNU_LD), with the same release's ar beside it, and its
# x86_64-w64-mingw32 build, the MinGW
# reference the PE suites compare with (BALD_REFERENCE_MINGW_LD). Ubuntu
# 24.04's own ld and MinGW ld are 2.42 snapshots with different layout and
# export rules; its ar indexes only the IR symbols of an object that also
# holds native code. Needs a C compiler, make, bison, flex, texinfo and curl.
#
#   scripts/build-gnu-ld.sh [PREFIX]
#
# Installs PREFIX/binutils-2.44/bin/{ld,ar} and
# PREFIX/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld (default
# PREFIX /opt/bald-test) and prints both paths, one per line. Rerunning skips
# a build whose ld already exists.
set -euo pipefail

prefix=${1:-/opt/bald-test}
binutils=2.44
ld="$prefix/binutils-$binutils/bin/ld"
ar="$prefix/binutils-$binutils/bin/ar"
mingw="$prefix/binutils-$binutils-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"

if [ ! -x "$ld" ] || [ ! -x "$ar" ] || [ ! -x "$mingw" ]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  curl -fsSL "https://ftp.gnu.org/gnu/binutils/binutils-$binutils.tar.xz" | tar xJ -C "$work"
  # build <install prefix> <targets> <extra configure arguments...>
  build() {
    local dir
    dir=$(mktemp -d "$work/build.XXXXXX")
    (cd "$dir" &&
      "../binutils-$binutils/configure" --prefix="$1" "${@:3}" \
        --disable-gdb --disable-gdbserver --disable-sim --disable-gprofng \
        --disable-nls --disable-werror --without-zstd >/dev/null &&
      make -j"$(nproc)" $(printf 'all-%s ' $2) >/dev/null &&
      make $(printf 'install-%s ' $2) >/dev/null)
  }
  [ -x "$ld" ] && [ -x "$ar" ] || build "$prefix/binutils-$binutils" "ld binutils"
  [ -x "$mingw" ] || build "$prefix/binutils-$binutils-x86_64-w64-mingw32" ld --target=x86_64-w64-mingw32
fi
echo "$ld"
echo "$mingw"
