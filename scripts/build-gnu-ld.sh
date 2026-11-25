#!/usr/bin/env bash
# Build GNU ld 2.44, the reference the script-layout suites follow
# (BALD_REFERENCE_GNU_LD), with the same release's ar and shared libctf
# beside it, and its x86_64-w64-mingw32 build, the MinGW reference the PE
# suites compare with (BALD_REFERENCE_MINGW_LD). The CTF differential oracles
# load that libctf (BALD_REFERENCE_LIBCTF). Ubuntu 24.04's own ld, MinGW ld
# and libctf are 2.42 snapshots with different layout and export rules, and
# its libctf links non-root-visible types as root-visible; its ar indexes only the IR
# symbols of an object that also holds native code.
#
# One more 2.44 ld serves the AArch64, RISC-V, s390x and PowerPC references:
# built for all five targets, it runs as each through a wrapper that sets its
# default emulation (LDEMULATION; an explicit -m still wins). Its links are
# byte-identical to single-target builds': the configure defaults that depend
# on the target agree for these five. The CTF oracle links its s390x and
# PowerPC cases with the cross ld it finds on PATH, so PREFIX/binutils-2.44-
# cross/bin goes on PATH; the AArch64 and RISC-V GNU reference rows use the
# fixed paths PREFIX/binutils-2.44-TARGET/bin/TARGET-ld.
#
# Needs a C compiler, make, bison, flex, texinfo and curl.
#
#   scripts/build-gnu-ld.sh [PREFIX]
#
# Installs PREFIX/binutils-2.44/bin/{ld,ar},
# PREFIX/binutils-2.44/lib/libctf.so.0,
# PREFIX/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld,
# PREFIX/binutils-2.44-cross/bin/{aarch64,riscv64,s390x,powerpc,powerpc64}-linux-gnu-ld
# and PREFIX/binutils-2.44-{aarch64,riscv64}-linux-gnu/bin/*-ld (default
# PREFIX /opt/bald-test), and prints the ld, MinGW ld and libctf paths and the
# cross directory, one per line. Rerunning skips a build whose output exists.
set -euo pipefail

prefix=${1:-/opt/bald-test}
binutils=2.44
ld="$prefix/binutils-$binutils/bin/ld"
ar="$prefix/binutils-$binutils/bin/ar"
ctf="$prefix/binutils-$binutils/lib/libctf.so.0"
mingw="$prefix/binutils-$binutils-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"
cross="$prefix/binutils-$binutils-cross/bin"
# Each cross target and its default emulation. The first is the build's own
# target; the rest are enabled beside it.
emulations="aarch64-linux-gnu:aarch64linux riscv64-linux-gnu:elf64lriscv
s390x-linux-gnu:elf64_s390 powerpc-linux-gnu:elf32ppclinux powerpc64-linux-gnu:elf64ppc"
multi="$cross/aarch64-linux-gnu-ld.bfd"
own="aarch64-linux-gnu riscv64-linux-gnu"
crossed() {
  [ -x "$multi" ] || return 1
  for pair in $emulations; do [ -x "$cross/${pair%%:*}-ld" ] || return 1; done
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
  [ -x "$multi" ] || spawn build "$prefix/binutils-$binutils-cross" ld --target=aarch64-linux-gnu \
    --enable-targets=riscv64-linux-gnu,s390x-linux-gnu,powerpc-linux-gnu,powerpc64-linux-gnu
  for pid in "${pids[@]}"; do wait "$pid"; done
  for pair in $emulations; do
    target=${pair%%:*}
    rm -f "$cross/$target-ld"
    printf '#!/bin/sh\nLDEMULATION=%s exec "%s" "$@"\n' "${pair##*:}" "$multi" > "$cross/$target-ld"
    chmod +x "$cross/$target-ld"
  done
  for target in $own; do
    mkdir -p "$prefix/binutils-$binutils-$target/bin"
    ln -sf "$cross/$target-ld" "$prefix/binutils-$binutils-$target/bin/$target-ld"
  done
fi
echo "$ld"
echo "$mingw"
echo "$ctf"
echo "$cross"
