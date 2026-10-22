#!/bin/sh
# i386: R_386_SIZE32 against an undefined weak symbol in an executable.
# GNU ld writes 0 (the size of nothing) with no dynamic record; bald (both
# personalities) emits a dynamic R_386_SIZE32 against `w`, which glibc's
# loader applies through the NULL symbol: the program crashes before _start
# (SIGSEGV). x86-64 fixed this as Y4-1 (non-PIE) and Y28-3 (PIE). LLD 23 has
# no i386 SIZE32.
ARCH=i386
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    mov sz, %ebx            # exit status: the size (0)
    mov $1, %eax
    int $0x80
    .data
sz: .long w@SIZE
    .weak w
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
for o in -no-pie "-pie -z notext"; do
  echo "== $o"; each $o $DYN a.o "$LIBC"; runall
  readelf -r out.bald-ld 2>/dev/null | grep -i size
done
