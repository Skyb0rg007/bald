#!/bin/sh
# loongarch64, ld.lld mode: R_LARCH_TLS_DESC_PCREL20_S2 (`pcaddi $a0,
# %desc_pcrel_20(x)`, the TLS descriptor's one-instruction address form) is
# refused by bald ("is not supported"); LLD links it (kept, or relaxed in an
# executable) and the program reads the variable. GNU ld 2.44 fails an
# internal assertion on it.
ARCH=loongarch64
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    pcaddi $a0, %desc_pcrel_20(t)
    ld.d $ra, $a0, %desc_ld(t)
    jirl $ra, $ra, %desc_call(t)
    add.d $a0, $a0, $tp
    ld.d $a0, $a0, 0           # 42 if TLS were set up; here only linking
    li.w $a7, 93
    syscall 0
    .section .tdata,"awT",@progbits
    .globl t
t:  .dword 42
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -shared a.o
