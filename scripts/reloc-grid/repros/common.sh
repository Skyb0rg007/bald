# Sourced by the repro scripts: the four linkers for one target, a scratch
# directory, and `each`, which links with all four and prints the outcome.
#   ARCH=x86_64|aarch64|riscv64|i386|arm|ppc64le|loongarch64|s390x|sparc64|
#   ppc32|m68k|sh4 (set by the script before sourcing)
# Linkers come from the same variables as the grid (README.md): BALD,
# RELOC_GRID_LLD, RELOC_GRID_BINUTILS (or RELOC_GRID_WORK/binutils-2.44).
# The architectures added later also pass -m <emulation> ($EMUL) to every
# link, use the fetched 2.44 assembler when the host has no cross one, and
# the sysroots fetch-binutils.sh extracts (RELOC_GRID_WORK/sysroots).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
ARCH=${ARCH:-x86_64}
export BALD_CACHE=0
# bin/ld follows LLD unless asked; bin/ld.lld follows it regardless.
export BALD_PERSONALITY=gnu
WORK=${RELOC_GRID_WORK:-${TMPDIR:-/tmp}/reloc-grid}
BINUTILS=${RELOC_GRID_BINUTILS:-$WORK/binutils-2.44}
BALD=${BALD:-$REPO/target/debug/bald}
LLD="${RELOC_GRID_LLD:-$HOME/.rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld} -flavor gnu"
EMUL=
case $ARCH in
  i386) TRIPLE=i686-linux-gnu; EMUL="-m elf_i386" ;;
  arm) TRIPLE=arm-linux-gnueabihf; EMUL="-m armelf_linux_eabi" ;;
  ppc64le) TRIPLE=powerpc64le-linux-gnu; EMUL="-m elf64lppc" ;;
  ppc64) TRIPLE=powerpc64-linux-gnu; EMUL="-m elf64ppc" ;;
  loongarch64) TRIPLE=loongarch64-linux-gnu; EMUL="-m elf64loongarch" ;;
  s390x) TRIPLE=s390x-linux-gnu; EMUL="-m elf64_s390" ;;
  sparc64) TRIPLE=sparc64-linux-gnu; EMUL="-m elf64_sparc" ;;
  ppc32) TRIPLE=powerpc-linux-gnu; EMUL="-m elf32ppclinux" ;;
  m68k) TRIPLE=m68k-linux-gnu; EMUL="-m m68kelf" ;;
  sh4) TRIPLE=sh4-linux-gnu; EMUL="-m shlelf_linux" ;;
  *) TRIPLE=$ARCH-linux-gnu ;;
esac
BLIB=$BINUTILS/usr/lib/x86_64-linux-gnu
if [ -x "$BINUTILS/usr/bin/$TRIPLE-ld" ]; then
  GNU="env LD_LIBRARY_PATH=$BLIB $BINUTILS/usr/bin/$TRIPLE-ld"
elif [ "$ARCH" = x86_64 ]; then GNU=ld; else GNU=$TRIPLE-ld; fi
case $ARCH in
  x86_64) AS=as; RUN= ;;
  i386) AS="as --32"; RUN= ;;
  *) if command -v "$TRIPLE-as" >/dev/null; then AS=$TRIPLE-as
     else AS="env LD_LIBRARY_PATH=$BLIB $BINUTILS/usr/bin/$TRIPLE-as"; fi
     RUN=qemu-$ARCH-static ;;
esac
case $ARCH in
  x86_64) LDSO=/lib64/ld-linux-x86-64.so.2; SYSROOT= ;;
  aarch64) LDSO=/lib/ld-linux-aarch64.so.1; SYSROOT=/usr/aarch64-linux-gnu ;;
  riscv64) LDSO=/lib/ld-linux-riscv64-lp64d.so.1; SYSROOT=/usr/riscv64-linux-gnu ;;
  i386) LDSO=/lib/ld-linux.so.2; SYSROOT= ;;
  arm) LDSO=/lib/ld-linux-armhf.so.3; AS="$AS -march=armv7-a -mfloat-abi=hard" ;;
  ppc64le) LDSO=/lib64/ld64.so.2; RUN="qemu-ppc64le-static -cpu power10" ;;
  loongarch64) LDSO=/lib64/ld-linux-loongarch-lp64d.so.1 ;;
  s390x) LDSO=/lib/ld64.so.1 ;;
  sparc64) LDSO=/lib64/ld-linux.so.2 ;;
  ppc32) LDSO=/lib/ld.so.1; RUN=qemu-ppc-static ;;
  m68k) LDSO=/lib/ld.so.1; AS="$AS -m68020" ;;
  sh4) LDSO=/lib/ld-linux.so.2 ;;
esac
case $ARCH in
  arm|ppc64le|loongarch64|s390x|sparc64|ppc32|m68k|sh4)
    SYSROOT=/usr/$TRIPLE
    [ -e "$SYSROOT/lib/libc.so.6" ] || SYSROOT=$WORK/sysroots/usr/$TRIPLE ;;
esac
[ -n "$SYSROOT" ] && export QEMU_LD_PREFIX=$SYSROOT
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cd "$T"
mkdir bin; ln -s "$BALD" bin/ld; ln -s "$BALD" bin/ld.lld
DYN="-dynamic-linker $LDSO -rpath $T"
LIBC="$SYSROOT/lib/libc.so.6"; [ -z "$SYSROOT" ] && LIBC=/lib/x86_64-linux-gnu/libc.so.6
[ "$ARCH" = i386 ] && LIBC=/usr/lib/i386-linux-gnu/libc.so.6
LDSO_FILE=${SYSROOT:-}/lib/$(basename $LDSO); [ "$ARCH" = i386 ] && LDSO_FILE=/usr/lib/i386-linux-gnu/ld-linux.so.2
each() { # each <args...>: link out.<linker> with all four; print rc and first error line
  for n in gnu lld bald-ld bald-ld.lld; do
    case $n in gnu) L=$GNU;; lld) L=$LLD;; bald-ld) L=bin/ld;; bald-ld.lld) L=bin/ld.lld;; esac
    if out=$($L $EMUL "$@" -o "out.$n" 2>&1); then echo "$n: linked";
    else echo "$n: refused: $(echo "$out" | grep -v -i warning | head -1 | cut -c1-160)"; fi
  done
}
runall() { # runall: run each linked out.<linker>, print its exit status and output
  for n in gnu lld bald-ld bald-ld.lld; do
    [ -f out.$n ] || continue
    o=$($RUN ./out.$n 2>&1); echo "run $n: rc=$? $(echo "$o" | head -1 | cut -c1-120)"
  done
}
