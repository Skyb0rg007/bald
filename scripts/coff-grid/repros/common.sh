# Sourced by the repro scripts: the six linkers of the PE/COFF grid, a
# scratch directory with kernel32.lib, and helpers that link with each and
# print the outcome.
#   ARCH=amd64|i386 (set by the script before sourcing)
# Linkers come from the same variables as the grid (README.md): BALD,
# COFF_GRID_LLD, COFF_GRID_GNU_LD_AMD64 / _I386.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
ARCH=${ARCH:-amd64}
export BALD_CACHE=0 WINEDEBUG=-all
BALD=${BALD:-$REPO/target/debug/bald}
RUST_LLD=${COFF_GRID_LLD:-$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld}
case $ARCH in
  amd64) TRIPLE=x86_64-pc-windows-msvc; EMUL=i386pep; DLLM=i386:x86-64; MACH=x64
         GNU=${COFF_GRID_GNU_LD_AMD64:-x86_64-w64-mingw32-ld}; U=
         K32="ExitProcess" ;;
  i386)  TRIPLE=i686-pc-windows-msvc; EMUL=i386pe; DLLM=i386; MACH=x86
         GNU=${COFF_GRID_GNU_LD_I386:-i686-w64-mingw32-ld}; U=_
         K32="ExitProcess@4" ;;
esac
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cd "$T"
mkdir bin; ln -s "$BALD" bin/lld-link; ln -s "$BALD" bin/ld; ln -s "$BALD" bin/ld.lld
printf 'LIBRARY kernel32.dll\nEXPORTS\n  %s\n' "$K32" > k32.def
llvm-dlltool -m $DLLM $([ $ARCH = i386 ] && echo -k) -d k32.def -l kernel32.lib
asm() { llvm-mc --triple=$TRIPLE -filetype=obj "$1" -o "$2"; }  # asm <src> <obj>
# link_all <lld-link args> -- <mingw args>: links out.<linker>.exe with all
# six (lld-link args get /out:, MinGW args get -o) and prints each outcome.
link_all() {
  la=(); ma=(); seen=
  for a in "$@"; do if [ "$a" = -- ]; then seen=1; elif [ -n "$seen" ]; then ma+=("$a"); else la+=("$a"); fi; done
  for n in lld-link bald-lld-link gnu-ld lld-mingw bald-ld bald-ld.lld; do
    case $n in
      lld-link) c=("$RUST_LLD" -flavor link /nologo /machine:$MACH "${la[@]}" /out:out.$n.exe) ;;
      bald-lld-link) c=(bin/lld-link /nologo /machine:$MACH "${la[@]}" /out:out.$n.exe) ;;
      gnu-ld) c=("$GNU" -m $EMUL "${ma[@]}" -o out.$n.exe) ;;
      lld-mingw) c=("$RUST_LLD" -flavor gnu -m $EMUL "${ma[@]}" -o out.$n.exe) ;;
      bald-ld) c=(bin/ld -m $EMUL "${ma[@]}" -o out.$n.exe) ;;
      bald-ld.lld) c=(bin/ld.lld -m $EMUL "${ma[@]}" -o out.$n.exe) ;;
    esac
    rm -f out.$n.exe
    if out=$("${c[@]}" 2>&1); then echo "$n: linked";
    else echo "$n: refused: $(echo "$out" | grep -v -i warning | head -1 | cut -c1-170)"; fi
  done
}
runall() { # run each linked out.*.exe under wine; print its exit status
  for f in out.*.exe; do
    [ -f "$f" ] || continue
    wine "./$f" </dev/null >/dev/null 2>&1; echo "run ${f#out.}: rc=$?"
  done
}
