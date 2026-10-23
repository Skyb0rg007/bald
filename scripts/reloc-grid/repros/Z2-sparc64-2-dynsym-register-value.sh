#!/bin/sh
# sparc64: a shared library whose object reserves an application register
# (GCC writes `.register %g2, #scratch` for code that uses %g2, glibc's crt1
# `.register %g7, __thread_self`) gets an STT_REGISTER symbol in .dynsym.
# bald writes it with st_value 0 (the register number belongs there, as GNU
# ld writes it, and DT_SPARC_REGISTER is missing), so GNU ld 2.44 refuses to
# link anything against the library: "only registers %g[2367] can be
# declared using STT_REGISTER". docs/compatibility.md says "nothing reads
# them"; GNU ld does.
ARCH=sparc64
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .register %g2, #scratch
    .text
    .balign 4
    .globl f
    .type f, @function
f:  mov 1, %g2
    retl
    mov %g2, %o0
    .size f, .-f
    .section .note.GNU-stack,"",@progbits
S
cat > main.s <<'S'
    .globl _start
_start:
    call f
    nop
    mov 188, %g1               ! exit_group(f())
    ta 0x6d
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS main.s -o main.o
for n in gnu bald-ld bald-ld.lld; do
  case $n in gnu) L=$GNU;; bald-ld) L=bin/ld;; bald-ld.lld) L=bin/ld.lld;; esac
  $L $EMUL -shared -soname lib$n.so -o lib$n.so lib.o || continue
  echo "lib$n.so .dynsym register: $(env LD_LIBRARY_PATH=$BLIB $BINUTILS/usr/bin/$TRIPLE-readelf --dyn-syms -W lib$n.so | grep REGISTER | head -1)"
  if out=$($GNU $EMUL -o exe.$n $DYN main.o lib$n.so 2>&1); then echo "  GNU ld links an executable against lib$n.so"
  else echo "  GNU ld refuses lib$n.so: $(echo "$out" | head -1 | sed 's/.*-ld: //')"; fi
done
