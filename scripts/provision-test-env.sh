#!/usr/bin/env bash
# Provision an Ubuntu 24.04 x86-64 host to run every bald test and bug hunt
# without skips: what scripts/nightly.sh needs.
#
#   sudo scripts/provision-test-env.sh [PREFIX]
#
# Installs, by package: 32-bit GCC (multilib; it conflicts with the cross
# GCCs the cross CI job uses, so run this on its own host), the clang 18
# profiling runtime, DejaGnu and the binutils build tools, and clang/LLVM 22
# from apt.llvm.org. Builds into PREFIX (default /opt/bald-test):
#
#   PREFIX/binutils-2.44/bin/ld  GNU ld 2.44, the reference the script-layout
#                                suites follow (BALD_REFERENCE_GNU_LD); Ubuntu
#                                24.04's own is 2.42
#   PREFIX/llvm22/bin            clang and LLVM tools 22 under their plain
#                                names, for the tests whose relocations or
#                                CFGuard metadata clang 18 cannot write
#   PREFIX/cross/bin             qemu-ARCH for the user-mode emulators and
#                                the LoongArch GCC 14 under its unversioned
#                                names, for the cross runs of the Wild and
#                                mold suites (the AArch64, RISC-V and POWER
#                                cross GCCs are packaged under those names)
#
# and writes PREFIX/env.sh, which nightly.sh sources. Rerunning skips what is
# already there.
set -euo pipefail

prefix=${1:-/opt/bald-test}
binutils=2.44
llvm=22
mkdir -p "$prefix"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  build-essential gcc-multilib g++-multilib libclang-rt-18-dev \
  dejagnu bison flex texinfo curl gnupg ca-certificates xz-utils \
  pkg-config libfreetype-dev libx11-dev libxext-dev libgl-dev libegl-dev \
  qemu-user-static g++-aarch64-linux-gnu g++-riscv64-linux-gnu \
  g++-powerpc64le-linux-gnu g++-14-loongarch64-linux-gnu

if ! command -v "clang-$llvm" >/dev/null; then
  curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key \
    | gpg --dearmor > /etc/apt/trusted.gpg.d/apt.llvm.org.gpg
  echo "deb http://apt.llvm.org/noble/ llvm-toolchain-noble-$llvm main" \
    > "/etc/apt/sources.list.d/llvm$llvm.list"
  apt-get update
  apt-get install -y --no-install-recommends "clang-$llvm" "lld-$llvm" "llvm-$llvm"
fi
mkdir -p "$prefix/llvm$llvm/bin"
for tool in clang clang++ llvm-mc llvm-objdump llvm-readobj llvm-readelf llvm-nm llvm-ar; do
  ln -sf "/usr/lib/llvm-$llvm/bin/$tool" "$prefix/llvm$llvm/bin/$tool"
done

mkdir -p "$prefix/cross/bin"
for arch in aarch64 riscv64 loongarch64 ppc64le; do
  ln -sf "/usr/bin/qemu-$arch-static" "$prefix/cross/bin/qemu-$arch"
done
for tool in gcc g++ gcc-ar gcc-nm gcc-ranlib; do
  ln -sf "/usr/bin/loongarch64-linux-gnu-$tool-14" "$prefix/cross/bin/loongarch64-linux-gnu-$tool"
done

if [ ! -x "$prefix/binutils-$binutils/bin/ld" ]; then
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

cat > "$prefix/env.sh" <<EOF
# Written by scripts/provision-test-env.sh.
export BALD_REFERENCE_GNU_LD=$prefix/binutils-$binutils/bin/ld
export BALD_TEST_LLVM${llvm}_BIN=$prefix/llvm$llvm/bin
export BALD_TEST_CROSS_BIN=$prefix/cross/bin
EOF
echo "provisioned $prefix; source $prefix/env.sh"
