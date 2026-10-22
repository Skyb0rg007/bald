#!/bin/sh
# -pie -z text (or, run as ld.lld, no -z option: ld.lld's default): a
# read-only absolute word naming an undefined weak symbol the loader may
# bind. LLD refuses ("relocation R_X86_64_64 cannot be used against symbol
# 'w'; recompile with -fPIC"), and on aarch64 GNU ld refuses too ("read-only
# segment has dynamic relocations"). bald links and writes 0 into the word
# with no record (x86-64: while exporting w with a stray JUMP_SLOT), so a
# definition loaded at run time is never seen: ld.lld mode on x86-64 (also
# SIZE32/SIZE64 words), both personalities on aarch64. Under -z notext the
# word is a symbolic text relocation (Y29-2/Y29-4).
#   ARCH=x86_64 (default) | aarch64
ARCH=${ARCH:-x86_64}
. "$(dirname "$0")/common.sh"
case $ARCH in
x86_64)
  cat > m.s <<'S'
    .globl _start
_start:
    mov word(%rip), %rdi
    test %rdi, %rdi
    setne %dil
    movzbl %dil, %edi
    mov $60, %eax
    syscall
word:
    .quad w
    .weak w
    .section .note.GNU-stack,"",@progbits
S
  printf '.data\n.globl w\n.type w,@object\n.size w,8\nw: .quad 1\n.section .note.GNU-stack,"",@progbits\n' > w.s ;;
aarch64)
  cat > m.s <<'S'
    .globl _start
_start:
    ldr x0, word
    cmp x0, #0
    cset x0, ne
    mov x8, #93
    svc #0
    .balign 8
word:
    .xword w
    .weak w
    .section .note.GNU-stack,"",%progbits
S
  printf '.data\n.globl w\n.type w,%%object\n.size w,8\nw: .xword 1\n.section .note.GNU-stack,"",%%progbits\n' > w.s ;;
esac
$AS m.s -o m.o; $AS w.s -o w.o; $GNU $EMUL -shared -o libw.so w.o
for z in "-z text" "" "-z notext"; do
  echo "== $ARCH -pie ${z:-(no -z option)}"
  each -pie $z $DYN m.o "$LIBC"
  for n in gnu lld bald-ld bald-ld.lld; do
    [ -f out.$n ] || continue
    echo "-- $n: records naming w: $(readelf -rW out.$n | grep -w w | awk '{print $3}' | tr '\n' ' ')"
    if [ -n "$RUN" ]; then QEMU_SET_ENV=LD_PRELOAD=$T/libw.so $RUN ./out.$n
    else LD_PRELOAD=$T/libw.so ./out.$n; fi
    echo "   run with libw.so preloaded: exit=$? (1 = word bound to w)"
  done
  rm -f out.*
done
