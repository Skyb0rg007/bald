#!/bin/sh
# s390x, -no-pie: `larl %r2, f@PLT` (GCC's non-PIC way to take a function's
# address) naming a shared library's protected function. GNU ld 2.44 links
# (canonical PLT entry) and LLD 23 links (the PLT entry's address); bald
# refuses in both personalities ("cannot preempt symbol `pf': non-PIC code
# takes the address of a protected function"), since it turns larl@PLT into
# an address-taking reference (docs: as GNU ld does) and then applies the
# protected-function check GNU ld does not apply here.
ARCH=s390x
. "$(dirname "$0")/common.sh"
printf '.text\n.globl pf\n.protected pf\n.type pf,@function\npf: lghi %%r2, 42\nbr %%r14\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > a.s <<'S'
    .globl _start
_start:
    larl %r1, pf@PLT
    basr %r14, %r1          # 42
    svc 1
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -soname libpf.so -o libpf.so lib.o
each -no-pie $DYN a.o libpf.so "$LIBC" "$LDSO_FILE"; runall
