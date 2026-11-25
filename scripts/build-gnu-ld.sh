#!/usr/bin/env bash
# Build GNU ld 2.44, the reference the script-layout suites follow
# (BALD_REFERENCE_GNU_LD), with the same release's ar and shared libctf
# beside it, and its x86_64-w64-mingw32 build, the MinGW reference the PE
# suites compare with (BALD_REFERENCE_MINGW_LD). The CTF differential oracles
# load that libctf (BALD_REFERENCE_LIBCTF). Ubuntu 24.04's own ld, MinGW ld
# and libctf are 2.42 snapshots with different layout and export rules, and
# its libctf marks fewer merged types root-visible; its ar indexes only the IR
# symbols of an object that also holds native code. The CTF oracle links its
# s390x and PowerPC cases with the cross ld of each compiler it finds on
# PATH: their 2.44 builds go in PREFIX/binutils-2.44-cross/bin, for PATH.
# The AArch64 and RISC-V GNU reference rows use 2.44 builds of those targets'
# ld at the fixed paths PREFIX/binutils-2.44-TARGET/bin/TARGET-ld.
# Needs a C compiler, make, bison, flex, texinfo and curl.
#
#   scripts/build-gnu-ld.sh [PREFIX]
#
# Installs PREFIX/binutils-2.44/bin/{ld,ar},
# PREFIX/binutils-2.44/lib/libctf.so.0 and
# PREFIX/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld and
# PREFIX/binutils-2.44-cross/bin/{s390x,powerpc,powerpc64}-linux-gnu-ld,
# PREFIX/binutils-2.44-{aarch64,riscv64}-linux-gnu/bin/*-ld
# (default PREFIX /opt/bald-test) and prints the ld, MinGW ld and libctf
# paths and the cross directory, one per line. Rerunning skips a build whose
# output already exists.
set -euo pipefail

prefix=${1:-/opt/bald-test}
binutils=2.44
ld="$prefix/binutils-$binutils/bin/ld"
ar="$prefix/binutils-$binutils/bin/ar"
ctf="$prefix/binutils-$binutils/lib/libctf.so.0"
mingw="$prefix/binutils-$binutils-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"
cross="$prefix/binutils-$binutils-cross/bin"
targets="s390x-linux-gnu powerpc-linux-gnu powerpc64-linux-gnu"
own="aarch64-linux-gnu riscv64-linux-gnu"
crossed() {
  for target in $targets; do [ -x "$cross/$target-ld" ] || return 1; done
  for target in $own; do [ -x "$prefix/binutils-$binutils-$target/bin/$target-ld" ] || return 1; done
}

if [ ! -x "$ld" ] || [ ! -x "$ar" ] || [ ! -e "$ctf" ] || [ ! -x "$mingw" ] || ! crossed; then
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
        --disable-nls --disable-werror --without-zstd CFLAGS=-O2 CXXFLAGS=-O2 >/dev/null &&
      make -j"$(nproc)" $(printf 'all-%s ' $2) >/dev/null &&
      make $(printf 'install-%s ' $2) >/dev/null)
  }
  # The builds run concurrently: most of each is a serial configure.
  pids=()
  spawn() { "$@" & pids+=("$!"); }
  # One tree builds ld, ar and the shared libctf, which shares their libbfd.
  [ -x "$ld" ] && [ -x "$ar" ] && [ -e "$ctf" ] ||
    spawn build "$prefix/binutils-$binutils" "ld binutils libctf" --enable-shared
  [ -x "$mingw" ] || spawn build "$prefix/binutils-$binutils-x86_64-w64-mingw32" ld --target=x86_64-w64-mingw32
  for target in $targets; do
    [ -x "$cross/$target-ld" ] || spawn build "$prefix/binutils-$binutils-cross" ld --target="$target"
  done
  for target in $own; do
    [ -x "$prefix/binutils-$binutils-$target/bin/$target-ld" ] ||
      spawn build "$prefix/binutils-$binutils-$target" ld --target="$target"
  done
  for pid in "${pids[@]}"; do wait "$pid"; done
fi
echo "$ld"
echo "$mingw"
echo "$ctf"
echo "$cross"
