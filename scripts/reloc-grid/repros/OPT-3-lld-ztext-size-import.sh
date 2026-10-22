#!/bin/sh
# x86-64 ld.lld mode, -z text: an executable's read-only R_X86_64_SIZE64
# naming a shared library's object. LLD copies the object (R_X86_64_COPY)
# and writes its size (32) at link time. bald run as ld.lld keeps a dynamic
# SIZE64 record in .text and refuses it as a text relocation. (GNU ld
# refuses too: "read-only segment has dynamic relocations"; bald as ld
# matches it.)
ARCH=x86_64
. "$(dirname "$0")/common.sh"
printf '.data\n.globl obj\n.type obj,@object\n.size obj,32\nobj: .zero 32\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > m.s <<'S'
    .globl _start
_start:
    mov word(%rip), %rdi
    mov $60, %eax
    syscall
word:
    .reloc ., R_X86_64_SIZE64, obj
    .quad 0
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS m.s -o m.o
$GNU -shared -soname libobj.so -o libobj.so lib.o
for out in -no-pie -pie; do
  echo "== $out -z text"
  each $out -z text $DYN m.o libobj.so
  runall   # rc=32: the object's size
  rm -f out.*
done
