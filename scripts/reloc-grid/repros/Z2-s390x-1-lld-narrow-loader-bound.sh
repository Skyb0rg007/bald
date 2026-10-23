#!/bin/sh
# s390x sibling of Y29-3 / RG3 / LA-2 / PPC64-2: in ld.lld mode, an
# absolute R_390_16 or R_390_32 field naming a symbol the loader may bind
# is resolved at link time: an undefined weak symbol in a PIE (0), a
# preemptible absolute symbol in a shared library (0x1234). LLD 23 refuses
# both ("cannot be used against symbol ...; recompile with -fPIC"), as bald
# does on aarch64, riscv64, loongarch64 and ppc64.
ARCH=s390x
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: br %%r14\n.data\n.short w\n.long w\n.weak w\n.section .note.GNU-stack,"",@progbits\n' > a.s
printf '.data\n.short abs\n.long abs\n.section .note.GNU-stack,"",@progbits\n' > b.s
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS a.s -o a.o; $AS b.s -o b.o; $AS abs.s -o abs.o
echo "== undefined weak, -pie"; each -pie $DYN a.o "$LIBC" "$LDSO_FILE"
echo "== preemptible absolute symbol, -shared"; each -shared b.o abs.o
