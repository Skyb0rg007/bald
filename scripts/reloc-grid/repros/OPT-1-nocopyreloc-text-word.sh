#!/bin/sh
# -z nocopyreloc -z notext: an executable's absolute word in .text naming a
# shared library's object. GNU ld and LLD write a symbolic text relocation
# (R_X86_64_64 / R_AARCH64_ABS64) and the program reads the library's value.
# bald run as ld (GNU mode) still asks for a COPY relocation and then
# refuses the link ("-z nocopyreloc: input requires a COPY relocation"):
# x86-64 PIE and non-PIE, aarch64 non-PIE. Run as ld.lld it links like LLD.
#   ARCH=x86_64 (default) | aarch64
ARCH=${ARCH:-x86_64}
. "$(dirname "$0")/common.sh"
case $ARCH in
x86_64)
  printf '.data\n.globl obj\n.type obj,@object\n.size obj,8\nobj: .quad 42\n.section .note.GNU-stack,"",@progbits\n' > lib.s
  cat > m.s <<'S'
    .globl _start
_start:
    mov word(%rip), %rax
    mov (%rax), %rdi
    mov $60, %eax
    syscall
word:
    .quad obj
    .section .note.GNU-stack,"",@progbits
S
  OUTS="-no-pie -pie" ;;
aarch64)
  printf '.data\n.globl obj\n.type obj,%%object\n.size obj,8\nobj: .xword 42\n.section .note.GNU-stack,"",%%progbits\n' > lib.s
  cat > m.s <<'S'
    .globl _start
_start:
    ldr x0, word
    ldr x0, [x0]
    mov x8, #93
    svc #0
    .balign 8
word:
    .xword obj
    .section .note.GNU-stack,"",%progbits
S
  OUTS="-no-pie" ;;
esac
$AS lib.s -o lib.o; $AS m.s -o m.o
$GNU $EMUL -shared -soname libobj.so -o libobj.so lib.o
for out in $OUTS; do
  echo "== $ARCH $out -z notext -z nocopyreloc, a word naming obj in .text"
  each $out -z notext -z nocopyreloc $DYN m.o libobj.so
  for n in gnu lld bald-ld bald-ld.lld; do
    [ -f out.$n ] || continue
    echo "-- $n: $(readelf -rW out.$n | grep -w obj | awk '{print $3}' | tr '\n' ' ')"
  done
  runall   # rc=42: the word holds the library's address
  rm -f out.*
done
