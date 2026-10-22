#!/bin/sh
# ld.lld mode, -pie -z notext: an R_X86_64_64 word in .text naming an
# undefined weak symbol. LLD leaves it to the loader (a symbolic text
# relocation), so a definition loaded at run time (here via LD_PRELOAD) is
# seen. bald-as-ld.lld writes 0 with no record: the word stays null.
# (GNU ld also writes 0, so bald-as-ld matches it.)
ARCH=x86_64
. "$(dirname "$0")/common.sh"
cat > m.s <<'S'
    .globl _start
_start:
    mov word(%rip), %rax
    test %rax, %rax
    setne %dil
    movzbl %dil, %edi
    mov $60, %eax
    syscall
word:
    .quad w
    .weak w
    .section .note.GNU-stack,"",@progbits
S
printf '.data\n.globl w\n.type w,@object\n.size w,8\nw: .quad 1\n.section .note.GNU-stack,"",@progbits\n' > w.s
$AS m.s -o m.o; $AS w.s -o w.o
$GNU -shared -o libw.so w.o
each -pie -z notext $DYN m.o "$LIBC"
for n in gnu lld bald-ld bald-ld.lld; do
  [ -f out.$n ] && { LD_PRELOAD=$T/libw.so ./out.$n; echo "run $n with w preloaded: exit=$? (1 = word bound to w)";
                     readelf -rW out.$n | grep -w w || echo "    (no dynamic record for w)"; }
done
