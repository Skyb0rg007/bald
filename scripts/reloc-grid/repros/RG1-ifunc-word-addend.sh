#!/bin/sh
# A PIE's .quad naming its own IFUNC with a non-zero addend (f+8). GNU ld
# refuses ("has non-zero addend"); LLD points the word at the canonical
# .iplt stub + 8 with a RELATIVE record. bald (both personalities) writes
# R_X86_64_IRELATIVE with addend resolver+8, so the loader calls into the
# middle of the resolver (here: into f_impl, whose return value becomes the
# word) and the program crashes or reads garbage.
ARCH=x86_64
. "$(dirname "$0")/common.sh"
cat > i.s <<'S'
    .globl _start
_start:
    mov word(%rip), %rax       # f + 8
    sub $8, %rax
    call *%rax                 # f() = 42
    mov %eax, %edi
    mov $60, %eax
    syscall
    .type f, @gnu_indirect_function
f:  lea f_impl(%rip), %rax     # 7 bytes
    ret                        # f+8 is f_impl
f_impl:
    mov $42, %eax
    ret
    .data
word:
    .quad f+8
    .section .note.GNU-stack,"",@progbits
S
$AS i.s -o i.o
each -pie $DYN i.o "$LIBC"
for n in lld bald-ld bald-ld.lld; do
  [ -f out.$n ] || continue
  ./out.$n; echo "run $n: exit=$? (42 expected)"
  readelf -rW out.$n | grep -E "IRELATIVE|RELATIVE" | sed 's/^/    /'
done
