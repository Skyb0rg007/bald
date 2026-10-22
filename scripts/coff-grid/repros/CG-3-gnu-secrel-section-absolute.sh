#!/bin/bash
# CG-3 (low): GNU mode (bald as `ld -m i386pep`/`i386pe`) treats SECREL and
# SECTION against an absolute symbol as lld-link does: SECREL is refused
# ("unsupported relocation 0xb against an absolute PE symbol") and SECTION
# gets the section-count + 1 sentinel. GNU ld 2.42 writes the symbol's
# value for SECREL and 0 for SECTION. (lld-link and LLD's MinGW driver
# refuse SECREL as bald does.)
# Root cause: bald-pe-write-reloc/src/lib.rs:591-600 (SECTION of an absolute
# symbol goes to the sentinel computed at
# bald-pe-image-relocations/src/relocations.rs:391-402) and :656-659 (any
# other type against an absolute symbol, SECREL included, is refused); no
# GNU-mode path.
# Expected: bald-ld links and exits 0x1234 & 0xff (SECREL), as gnu-ld.
ARCH=${ARCH:-amd64}
. "$(dirname "$0")/common.sh"
printf '.globl %sabs_sym\n.set %sabs_sym, 0x1234\n' $U $U > abs.s
for f in secrel32 secidx; do
cat > t.s <<S
.text
.globl ${U}start
${U}start:
    sub \$40, %esp
    mov word, %eax
    push %eax
    call *__imp_${U}${K32}
.data
word: .$f ${U}abs_sym
    .short 0
S
[ $ARCH = amd64 ] && sed -i 's/%esp/%rsp/; s/mov word, %eax/mov word(%rip), %ecx/; s/push %eax//; s/call \*\(.*\)/call *\1(%rip)/' t.s
asm t.s t.o; asm abs.s abs.o
echo "-- .$f ${U}abs_sym (exit status = the field's low byte):"
link_all /entry:start /subsystem:console /nodefaultlib /safeseh:no t.o abs.o kernel32.lib -- \
  -e ${U}start --subsystem console t.o abs.o kernel32.lib 2>&1 | grep -v "safeseh"
runall
done
