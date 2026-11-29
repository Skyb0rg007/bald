#!/usr/bin/env bash
# Smoke-test the linkers `cargo install` put in BIN, run from outside the
# checkout, the way a compiler driver runs them.
#
#   scripts/test-installed-linkers.sh BIN          # needs gcc, binutils and
#                                                  # x86_64-w64-mingw32-as
#   scripts/test-installed-linkers.sh BIN --lto    # also LLVM LTO with clang
#   scripts/test-installed-linkers.sh BIN --no-lto # installed without LTO
#
# Without --lto no LLVM is needed: ELF links through gcc -B (GCC's own LTO
# plugin included), and
# Mach-O, PE/COFF and Wasm links use objects made without LLVM. With --lto,
# each linker also links LLVM bitcode; Wasm, PE and Mach-O LTO use the
# helper embedded by a build against an LLVM SDK, which is checked.
set -euo pipefail

bin=$(cd "$1" && pwd)
lto=${2:-}
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export BALD_CACHE=0 XDG_CACHE_HOME="$work/cache"

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
magic() { [ "$(od -An -tx1 -N"$2" "$1" | tr -d ' \n')" = "$3" ] || fail "$1 is not $4"; }
alias_dir() { mkdir -p "$1"; ln -sf "$bin/$2" "$1/$3"; }

programs="bald bald-elf bald-macho bald-pe bald-wasm bald-lto-build"
if [ "$lto" != --no-lto ]; then programs="$programs bald-wasm-lto"; fi
for name in $programs; do
  [ -x "$bin/$name" ] || fail "$bin/$name is not installed"
  "$bin/$name" --version | grep -q . || fail "$name --version printed nothing"
  "$bin/$name" --help >help || fail "$name --help failed"
  case $name in
    bald-wasm-lto) title=bald-wasm ;;
    bald-lto-build) title=Build ;;
    *) title=$name ;;
  esac
  [ "$(head -c ${#title} help)" = "$title" ] || fail "$name --help starts: $(head -1 help)"
done
pass "--version and --help"

# ELF: gcc runs the `ld` it finds through -B.
printf '#include <stdio.h>\nint main(void) { puts("hello"); return 0; }\n' >hello.c
gcc -c hello.c -o hello.o
gcc -flto -c hello.c -o hello-gcc-lto.o
for linker in bald bald-elf; do
  alias_dir "$linker" "$linker" ld
  if ! gcc -B "$linker/" -Wl,--version hello.o -o unused >gcc-version.log 2>gcc.log ||
    ! grep -q '(bald-' gcc-version.log; then
    cat gcc-version.log gcc.log >&2
    fail "gcc -B $linker/ did not run $linker"
  fi
  gcc -B "$linker/" hello.o -o "hello-$linker"
  [ "$(./"hello-$linker")" = hello ] || fail "$linker: wrong output"
  if [ "$lto" = --no-lto ]; then
    if gcc -B "$linker/" -flto hello-gcc-lto.o -o "lto-$linker" 2>gcc-lto.log; then
      fail "$linker: GCC LTO succeeded with the feature disabled"
    fi
    grep -q "built without LTO support" gcc-lto.log || fail "$linker: missing LTO diagnostic"
    pass "$linker: gcc link; disabled GCC LTO diagnosed"
  else
    gcc -B "$linker/" -flto hello-gcc-lto.o -o "lto-$linker"
    [ "$(./"lto-$linker")" = hello ] || fail "$linker: wrong GCC LTO output"
    pass "$linker: gcc link and GCC LTO plugin"
  fi
done

# Mach-O: a checked-in arm64 object, as a dylib, also run as ld64.lld.
macho=$repo/crates/bald/tests/fixtures/macho-arm64-negative-addend.o
for linker in bald bald-macho; do
  alias_dir "m-$linker" "$linker" ld64.lld
  for program in "$bin/$linker" "m-$linker/ld64.lld"; do
    "$program" -dylib -arch arm64 -platform_version macos 11.0 11.0 "$macho" -o "$linker.dylib"
    magic "$linker.dylib" 4 cffaedfe "a 64-bit Mach-O file"
  done
  pass "$linker: Mach-O dylib, also as ld64.lld"
done

# PE/COFF: a MinGW (GNU-style) and an lld-link command line.
printf '.globl mainCRTStartup\nmainCRTStartup:\n mov $42, %%eax\n ret\n' >start.s
x86_64-w64-mingw32-as start.s -o start.obj
for linker in bald bald-pe; do
  "$bin/$linker" -m i386pep --entry=mainCRTStartup --subsystem=console start.obj -o "gnu-$linker.exe"
  magic "gnu-$linker.exe" 2 4d5a "a PE image"
  alias_dir "p-$linker" "$linker" lld-link
  "p-$linker/lld-link" /out:"msvc-$linker.exe" /entry:mainCRTStartup /subsystem:console start.obj
  magic "msvc-$linker.exe" 2 4d5a "a PE image"
  pass "$linker: PE executable, MinGW style and as lld-link"
done

# Wasm: a relocatable object exporting `f`, which returns 42.
printf '\0asm\1\0\0\0\1\5\1\x60\0\1\x7f\3\2\1\0\n\6\1\4\0\x41\x2a\x0b' >f.o
printf '\0\x11\7linking\2\x08\6\1\0\0\0\1f' >>f.o
alias_dir wasm-ld bald-wasm wasm-ld
for program in bald-wasm bald wasm-ld; do
  # The module's name section records the output's name: keep it the same.
  mkdir -p "$program"
  case $program in
    bald) "$bin/bald" --wasm --no-entry --export=f f.o -o bald/f.wasm ;;
    wasm-ld) wasm-ld/wasm-ld --no-entry --export=f f.o -o wasm-ld/f.wasm ;;
    *) "$bin/bald-wasm" --no-entry --export=f f.o -o bald-wasm/f.wasm ;;
  esac
  magic "$program/f.wasm" 4 0061736d "a Wasm module"
  cmp -s bald-wasm/f.wasm "$program/f.wasm" || fail "$program: Wasm output differs"
done
pass "bald-wasm, bald --wasm and wasm-ld: Wasm module"

if [ "$lto" = --lto ]; then
  printf 'int f(int x) { return x * 6; }\n' >f.c
  for linker in bald bald-elf; do
    for mode in -flto -flto=thin; do
      clang "$mode" --ld-path="$bin/$linker" hello.c -o "clang-$linker"
      [ "$(./"clang-$linker")" = hello ] || fail "$linker $mode: wrong output"
    done
    pass "$linker: clang LTO through LLVMgold"
  done
  # clang's Wasm driver ignores --ld-path; -fuse-ld takes the path instead.
  clang --target=wasm32 -flto -O2 -nostdlib -Wl,--no-entry -Wl,--export-all \
    -fuse-ld="$bin/bald-wasm" f.c -o f-lto.wasm
  for linker in bald bald-macho; do
    clang -target arm64-apple-macos11 -flto -shared -nostdlib -fuse-ld=lld \
      --ld-path="$bin/$linker" f.c -o "f-$linker.dylib"
  done
  for linker in bald bald-pe; do
    clang --target=x86_64-w64-mingw32 -flto -nostdlib -fuse-ld=lld -Wl,--entry=f \
      --ld-path="$bin/$linker" f.c -o "f-$linker.exe"
  done
  # A build against an LLVM SDK embeds the helper: extracted, not built.
  ls -d "$XDG_CACHE_HOME"/bald/lto/*/ | grep -qv /built/ \
    || fail "Wasm/Mach-O/PE LTO did not use the embedded helper"
  [ ! -e "$XDG_CACHE_HOME/bald/lto/built" ] || fail "LTO built a helper on demand"
  pass "Wasm, Mach-O and PE LTO with the embedded helper"
fi
