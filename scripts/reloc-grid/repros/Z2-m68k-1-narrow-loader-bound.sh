#!/bin/sh
# m68k sibling of Y29-3 / Z2-s390x-1: an R_68K_16 (or R_68K_8) field naming
# a symbol the loader may bind -- an undefined weak symbol in a PIE, a
# preemptible absolute symbol in a shared library -- is resolved at link
# time by bald (both personalities) with no dynamic record. GNU ld 2.44
# writes a symbolic R_68K_16 the loader fills (LLD has no m68k), so a
# definition the loader binds is never seen.
ARCH=m68k
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: rts\n.data\n.short w\n.weak w\n.section .note.GNU-stack,"",@progbits\n' > a.s
printf '.data\n.short abs\n.section .note.GNU-stack,"",@progbits\n' > b.s
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS a.s -o a.o; $AS b.s -o b.o; $AS abs.s -o abs.o
dyn() { env LD_LIBRARY_PATH=$BLIB $BINUTILS/usr/bin/$TRIPLE-readelf -rW "$1" | awk '/R_68K_16/ {print $3, $5}' | tr '\n' ' '; }
echo "== undefined weak, -pie"; each -pie $DYN a.o "$LIBC" "$LDSO_FILE"
for n in gnu bald-ld bald-ld.lld; do [ -f out.$n ] && echo "  $n: $(dyn out.$n)"; done
rm -f out.*
echo "== preemptible absolute symbol, -shared"; each -shared b.o abs.o
for n in gnu bald-ld bald-ld.lld; do [ -f out.$n ] && echo "  $n: $(dyn out.$n)"; done
