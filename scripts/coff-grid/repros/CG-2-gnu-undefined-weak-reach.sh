#!/bin/bash
# CG-2: GNU mode (bald as `ld -m i386pep`) accepts an IMAGE_REL_AMD64_ADDR32NB
# (and REL32_1..5) to an undefined weak symbol whose value does not fit the
# field, where GNU ld 2.42 refuses ("relocation truncated to fit: ...
# against undefined symbol `wu'"). Only plain REL32 (`if (f) f();`, Y19-2)
# is exempt in GNU ld.
# Root cause: bald-pe-image-relocations/src/relocations.rs:271-292 skips
# gnu_absolute_reach for every undefined weak target (the Y19-2 fix);
# GNU ld exempts only IMAGE_REL_AMD64_REL32.
# Expected: gnu-ld and bald-ld refuse. Observed: bald-ld links. (lld-link,
# LLD's MinGW driver and bald's other personalities truncate and link.)
ARCH=amd64 . "$(dirname "$0")/common.sh"
cat > t.s <<'S'
.text
.globl start
start:
    sub $40, %rsp
    mov rva(%rip), %ecx          # 0 - ImageBase does not fit an RVA field
    call *__imp_ExitProcess(%rip)
.weak wu
.data
rva: .rva wu                     # IMAGE_REL_AMD64_ADDR32NB
S
asm t.s t.o
link_all /entry:start /subsystem:console /nodefaultlib t.o kernel32.lib -- \
  -e start --subsystem console t.o kernel32.lib
# The same with IMAGE_REL_AMD64_REL32_1 (coffpatch.py sets the type):
cat > u.s <<'S'
.text
.globl start
start:
    sub $40, %rsp
    xor %ecx, %ecx
    call *__imp_ExitProcess(%rip)
.weak wu
    .byte 0x80, 0x3d             # cmp byte [rip+disp32], imm8
__fix0: .long wu
    .byte 0
S
asm u.s t.o
python3 -c "import sys; sys.path.insert(0, '$HERE/..'); import coffpatch; coffpatch.patch('t.o', [('type', '__fix0', 5)])"
echo "-- REL32_1:"
link_all /entry:start /subsystem:console /nodefaultlib t.o kernel32.lib -- \
  -e start --subsystem console t.o kernel32.lib
