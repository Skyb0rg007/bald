#!/bin/bash
# CG-1: bald as ld.lld's MinGW driver (`ld.lld -m i386pep`) refuses an AMD64
# REL32/REL32_1..5/ADDR32NB to an absolute symbol out of the field's reach
# with GNU ld's "relocation truncated to fit ... *ABS*" check. LLD's MinGW
# driver (like lld-link) links and truncates; only GNU ld refuses.
# Root cause: bald-pe-write-link/src/lib.rs:292 sets RelocationOptions.gnu =
# !stdcall.msvc, which is true for ld.lld's MinGW mode too, so
# bald-pe-image-relocations/src/relocations.rs:281-292 runs
# gnu_absolute_reach (relocations.rs:320-374) for it.
# Expected: gnu-ld refused; lld-mingw, bald-ld.lld linked (lld-link and
# bald-lld-link also link). Observed: bald-ld.lld refused.
ARCH=amd64 . "$(dirname "$0")/common.sh"
cat > t.s <<'S'
.text
.globl start
start:
    sub $40, %rsp
    lea abs_sym(%rip), %rax      # IMAGE_REL_AMD64_REL32 to 0x1234 from 0x140001000
    xor %ecx, %ecx
    call *__imp_ExitProcess(%rip)
S
printf '.globl abs_sym\n.set abs_sym, 0x1234\n' > abs.s
asm t.s t.o; asm abs.s abs.o
link_all /entry:start /subsystem:console /nodefaultlib t.o abs.o kernel32.lib -- \
  -e start --subsystem console t.o abs.o kernel32.lib
