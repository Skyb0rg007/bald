#!/bin/bash
# CG-5 (low): GNU mode on i386 never range-checks IMAGE_REL_I386_REL32;
# GNU ld 2.42 refuses a displacement S + A - (P + 4) outside the signed 32-bit
# range ("relocation truncated to fit: DISP32 against ..."), here the field's
# own label with A = -2^31. The wrapped value is right at run time (EIP
# arithmetic wraps), so only the diagnostic differs; lld-link and LLD's MinGW
# driver also wrap.
# Root cause: bald-pe-write-reloc/src/lib.rs:571-579 (i386 REL32 wraps with
# no GNU-mode check) and bald-pe-image-relocations/src/relocations.rs:313-315,334-338
# (gnu_absolute_reach only checks AMD64; its comment says GNU's i386 forms
# wrap without complaint, which holds for DIR32/DIR32NB but not REL32).
# Expected: gnu-ld and bald-ld refuse. Observed: bald-ld links.
ARCH=i386
. "$(dirname "$0")/common.sh"
cat > t.s <<'S'
.text
.globl _start
_start:
    push $0
    call *__imp__ExitProcess@4
.data
site:
__fix0: .long site-0x80000000   # set to IMAGE_REL_I386_REL32 below
S
asm t.s t.o
python3 -c "import sys; sys.path.insert(0, '$HERE/..'); import coffpatch; coffpatch.patch('t.o', [('type', '__fix0', 0x14)])"
link_all /entry:start /subsystem:console /nodefaultlib /safeseh:no t.o kernel32.lib -- \
  -e _start --subsystem console t.o kernel32.lib
