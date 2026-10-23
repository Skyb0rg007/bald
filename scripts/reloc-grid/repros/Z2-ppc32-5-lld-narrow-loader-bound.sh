#!/bin/sh
# ppc32 sibling of Y29-3 / PPC64-2 (and Z2-s390x-1): in ld.lld mode,
# `lis/addi` pieces (R_PPC_ADDR16_HA/HI/LO) naming a symbol the loader may
# bind are resolved at link time: an undefined weak symbol in a PIE, a
# preemptible absolute symbol in a shared library. LLD 23 refuses both
# ("relocation R_PPC_ADDR16_HA cannot be used against symbol ...").
ARCH=ppc32
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: lis 3, w@ha\naddi 3, 3, w@l\nli 0, 1\nsc\n.weak w\n.section .note.GNU-stack,"",@progbits\n' > a.s
printf '.text\n.globl f\nf: lis 3, abs@ha\naddi 3, 3, abs@l\nblr\n.section .note.GNU-stack,"",@progbits\n' > b.s
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS a.s -o a.o; $AS b.s -o b.o; $AS abs.s -o abs.o
echo "== undefined weak, -pie"; each -pie -z notext $DYN a.o "$LIBC" "$LDSO_FILE"
echo "== preemptible absolute symbol, -shared"; each -shared -z notext b.o abs.o
