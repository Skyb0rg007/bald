#!/bin/sh
# ppc64le, ld.lld mode (sibling of Y29-3): narrow absolute fields (ADDR32,
# ADDR16, the ADDR16_HI*/HIGHEST* instruction halves) against a symbol the
# loader may bind: an undefined weak symbol in a PIE, a preemptible
# absolute symbol in a shared library. LLD refuses ("cannot be used against
# symbol 'w'; recompile with -fPIC"); bald-as-ld.lld links them with the
# link-time value. (GNU ld links them too, so GNU mode matches GNU.)
ARCH=ppc64le
. "$(dirname "$0")/common.sh"
printf '.abiversion 2\n.globl _start\n_start: blr\n.data\n.long w\n.weak w\n.section .note.GNU-stack,"",@progbits\n' > a.s
printf '.abiversion 2\n.data\n.long abs\n.section .note.GNU-stack,"",@progbits\n' > b.s
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS a.s -o a.o; $AS b.s -o b.o; $AS abs.s -o abs.o
echo "== undefined weak, -pie"; each -pie $DYN a.o "$LIBC" "$LDSO_FILE"
echo "== preemptible absolute symbol, -shared"; each -shared b.o abs.o
