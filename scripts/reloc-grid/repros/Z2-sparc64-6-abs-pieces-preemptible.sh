#!/bin/sh
# sparc64 sibling of Y29-3 / LA-2: in a shared library, the instruction
# pieces of an absolute address (%hi/%lo, %h44/%m44/%l44, %hh/%hm/%lm)
# naming a preemptible absolute symbol are resolved at link time by bald,
# both personalities, with no dynamic record: an executable that interposes
# the symbol is not seen. GNU ld 2.44 writes R_SPARC_HI22/LO10 text
# relocations against the symbol (-z notext); bald refuses the same symbol
# in an R_SPARC_32 data word ("cannot be used in a position-independent
# output") and elsewhere refuses these pieces as LLD does.
ARCH=sparc64
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .text
    .balign 4
    .globl f
    .type f, @function
f:  sethi %hi(abs), %o0
    retl
    or %o0, %lo(abs), %o0
    .size f, .-f
    .section .note.GNU-stack,"",@progbits
S
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS lib.s -o lib.o; $AS abs.s -o abs.o
each -shared -z notext lib.o abs.o
for n in gnu bald-ld bald-ld.lld; do
  [ -f out.$n ] && echo "$n records: $(env LD_LIBRARY_PATH=$BLIB $BINUTILS/usr/bin/$TRIPLE-readelf -rW out.$n | awk '/R_SPARC/ {print $3, $5}' | tr '\n' ' ')"
done
