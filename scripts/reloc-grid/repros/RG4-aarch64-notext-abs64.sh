#!/bin/sh
# aarch64, -z notext: an ABS64 word in .text naming an import. GNU ld and LLD
# write a symbolic text relocation (R_AARCH64_ABS64 at the word). bald gives
# a library object a COPY and a function a canonical PLT entry instead, so
#  - a protected library object is refused in ld.lld mode (LLD links it);
#  - a word naming an undefined weak symbol is 0 with no record, so a
#    definition loaded at run time is never seen (both personalities).
ARCH=aarch64
. "$(dirname "$0")/common.sh"
printf '.data\n.globl pd\n.protected pd\n.type pd,%%object\n.size pd,8\npd: .xword 7\n.section .note.GNU-stack,"",%%progbits\n' > lib.s
printf '.globl w\n.data\n.type w,%%object\n.size w,8\nw: .xword 1\n' > w.s
cat > m.s <<'S'
    .globl _start
_start:
    ldr x0, word
    cmp x0, #0
    cset x0, ne
    mov x8, #93
    svc #0
word:
    .xword w
    .weak w
S
printf '.globl _start\n_start: ret\npdword: .xword pd\n' > p.s
$AS lib.s -o lib.o; $AS w.s -o w.o; $AS m.s -o m.o; $AS p.s -o p.o
$GNU -shared -soname libpd.so -o libpd.so lib.o
$GNU -shared -o libw.so w.o
echo "== -pie -z notext, word in .text naming a protected library object (GNU ld refuses too)"
each -pie -z notext $DYN p.o libpd.so "$LIBC"
rm -f out.*
echo "== -pie -z notext, word in .text naming an undefined weak symbol"
each -pie -z notext $DYN m.o "$LIBC"
for n in gnu lld bald-ld bald-ld.lld; do
  [ -f out.$n ] || continue
  echo "-- $n: $(readelf -rW out.$n | grep -w w | cut -c1-80 || true)"
  QEMU_SET_ENV=LD_PRELOAD=$T/libw.so $RUN ./out.$n; echo "    run with libw.so preloaded: exit=$? (1 = word bound to w)"
done
