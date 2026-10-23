#!/bin/sh
# m68k sibling of Y28-4 / Z2-s390x-2: GNU ld checks R_68K_16 and R_68K_8 as
# bitfields (-2^n .. 2^n - 1), so S+A = -32769 or -129 links; bald (both
# personalities; GNU ld is the only m68k reference) refuses ("is out of
# range: -32769 is not in [-32768, 65536)"), though docs/compatibility.md
# says these fields are "range-checked as GNU ld does".
ARCH=m68k
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: rts\n.data\n.reloc ., R_68K_16, far-32769\n.short 0\n.reloc ., R_68K_8, far-129\n.byte 0\n.section .note.GNU-stack,"",@progbits\n' > d.s
printf '.globl far\nfar = 0\n' > far.s
$AS d.s -o d.o; $AS far.s -o far.o
each -static d.o far.o
