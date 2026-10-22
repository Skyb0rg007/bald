#!/bin/sh
# loongarch64, GNU mode: a shared library's label difference (R_LARCH_ADD64
# / SUB64) naming its own preemptible IFUNC. GNU ld measures it to the
# IFUNC's PLT entry, so `word + &word` is a callable address and the call
# returns 42; bald writes a difference to a stand-in address that misses
# the call to f_impl (bald's output exits 52, not 42). (LLD writes another
# meaningless value; on riscv64 GNU ld refuses the same input, Y29-6.)
ARCH=loongarch64
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .text
    .globl call_f
    .type call_f, @function
call_f:
    addi.d $sp, $sp, -16
    st.d $ra, $sp, 8
    .option push
    .option norelax
    la.pcrel $t0, word
    .option pop
    ld.d $t1, $t0, 0
    add.d $t1, $t1, $t0        # f
    jirl $ra, $t1, 0
    ld.d $ra, $sp, 8
    addi.d $sp, $sp, 16
    ret
    .globl f
    .type f, @gnu_indirect_function
f:  .option push
    .option norelax
    la.pcrel $a0, f_impl
    .option pop
    ret
f_impl:
    li.w $a0, 42
    ret
    .data
word:
    .reloc word, R_LARCH_ADD64, f
    .reloc word, R_LARCH_SUB64, word
    .dword 0
    .section .note.GNU-stack,"",@progbits
S
cat > a.s <<'S'
    .globl _start
_start:
    bl call_f
    li.w $a7, 93
    syscall 0
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
for n in gnu bald-ld; do
  case $n in gnu) L=$GNU;; bald-ld) L=bin/ld;; esac
  $L $EMUL -shared -o lib$n.so lib.o && $GNU $EMUL -pie -o out.$n $DYN a.o lib$n.so "$LIBC" "$LDSO_FILE" \
    && echo "$n: linked" || echo "$n: refused"
done
runall
