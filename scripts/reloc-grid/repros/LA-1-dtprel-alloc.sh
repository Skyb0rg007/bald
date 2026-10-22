#!/bin/sh
# loongarch64: R_LARCH_TLS_DTPREL32/64 in an allocated section (a module's
# own thread-local's offset in its TLS block, written into data). GNU ld and
# LLD link it in an executable (GNU ld also in a shared library); bald
# refuses in both personalities ("R_LARCH_TLS_DTPREL64 is not supported").
# The riscv64 form was Y29-8 (fixed).
ARCH=loongarch64
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    la.pcrel $a0, off
    ld.d $a0, $a0, 0           # 8: t's offset in the block
    li.w $a7, 93
    syscall 0
    .data
off: .dword t@dtprel
    .section .tdata,"awT",@progbits
    .dword 0
t:  .dword 42
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o 2>/dev/null || { sed -i 's/\.dword t@dtprel/.reloc ., R_LARCH_TLS_DTPREL64, t\n    .dword 0/' a.s; $AS a.s -o a.o; }
each -static a.o; runall
