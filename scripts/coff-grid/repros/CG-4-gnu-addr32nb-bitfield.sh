#!/bin/bash
# CG-4 (low): GNU mode's reach check for IMAGE_REL_AMD64_ADDR32NB to an
# absolute symbol accepts S + A - ImageBase anywhere in [-2^32, 2^32); BFD's
# complain_overflow_bitfield accepts only [-2^31, 2^32) (a value that fits
# the field as signed or as unsigned). GNU ld 2.42 refuses
# `.rva abs_sym+0x7fffffff` (0x1234 + 0x7fffffff - 0x140000000 =
# -0xbfffedcd); bald as `ld -m i386pep` links it.
# Root cause: bald-pe-image-relocations/src/relocations.rs:350-353 (the
# "BFD's bitfield check" range starts at -(1 << 32)).
# Expected: gnu-ld and bald-ld refuse. Observed: bald-ld links.
ARCH=amd64
. "$(dirname "$0")/common.sh"
cat > t.s <<'S'
.text
.globl start
start:
    sub $40, %rsp
    mov rva(%rip), %ecx
    call *__imp_ExitProcess(%rip)
.data
rva: .rva abs_sym+0x7fffffff     # IMAGE_REL_AMD64_ADDR32NB
S
printf '.globl abs_sym\n.set abs_sym, 0x1234\n' > abs.s
asm t.s t.o; asm abs.s abs.o
link_all /entry:start /subsystem:console /nodefaultlib t.o abs.o kernel32.lib -- \
  -e start --subsystem console t.o abs.o kernel32.lib
