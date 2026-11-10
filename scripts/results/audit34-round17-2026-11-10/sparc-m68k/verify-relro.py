#!/usr/bin/env python3
"""Recheck the seven SPARC64/m68k RELRO cases named by the round-16 summary."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

SPARC = '''.globl _start
.text
_start:
  sethi %hi(_GLOBAL_OFFSET_TABLE_-4), %l7
  rd %pc, %o7
  add %l7, %lo(_GLOBAL_OFFSET_TABLE_+4), %l7
  add %l7, %o7, %l7
  sethi %gdop_hix22(wtab), %o0
  xor %o0, %gdop_lox10(wtab), %o0
  ldx [%l7 + %o0], %o0, %gdop(wtab)
  mov 1, %g1
  ta 0x6d
.section .data.rel.ro,"aw"
.xword 1
.section .wtab,"aw"
.globl wtab
wtab: .xword 1, 2, 3, 4
.data
.xword 5
'''
M68K = '''.text
.globl _start
_start: .long 0
.section .data.rel.ro,"aw"
.long 1
.section .wtab,"aw"
.globl wtab
wtab: .long 1, 2, 3, 4
.data
.long 5
'''


def run(args, **kwargs):
    result = subprocess.run([str(x) for x in args], check=True, text=True, capture_output=True,
                            env={**os.environ, 'BALD_CACHE': '0'}, **kwargs)
    return result.stdout


def inspect(path, page):
    phdr = run(['readelf', '-lW', path])
    relro = next((x.split() for x in phdr.splitlines() if x.lstrip().startswith('GNU_RELRO')), None)
    sections = run(['readelf', '-SW', path])
    row = next(x.split() for x in sections.splitlines() if '.w ' in x)
    at = row.index('.w')
    address, size = int(row[at + 2], 16), int(row[at + 4], 16)
    assert size > 0
    if relro is None:
        return f'.w={address:#x}+{size:#x}; no PT_GNU_RELRO'
    low = int(relro[2], 16) & -page
    high = (int(relro[2], 16) + int(relro[5], 16)) & -page
    assert not (low <= address < high), (path, address, low, high)
    return f'.w={address:#x}+{size:#x}; protected=[{low:#x},{high:#x})'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--sparc-ld', required=True, type=Path)
    parser.add_argument('--m68k-ld', required=True, type=Path)
    args = parser.parse_args()
    print('candidate:', args.bald)
    for name, path in [('SPARC GNU', args.sparc_ld), ('m68k GNU', args.m68k_ld)]:
        print(name, run([path, '--version']).splitlines()[0])
    print('assembler:', run(['llvm-mc', '--version']).splitlines()[0])
    total = 0
    with tempfile.TemporaryDirectory(prefix='bald-round17-relro-') as directory:
        root = Path(directory)
        candidate = root / 'ld'
        candidate.symlink_to(args.bald.resolve())
        (root / 'after.ld').write_text('SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;\n')
        (root / 'before.ld').write_text('SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT BEFORE .data;\n')
        for triple, source, reference, page, cases in [
            ('sparc64-linux-gnu', SPARC, args.sparc_ld, 0x2000,
             [('-static', '-T', 'after.ld'), ('-T', 'after.ld'),
              ('-static', '-z', 'now', '-T', 'before.ld'), ('-z', 'now', '-T', 'before.ld')]),
            ('m68k-linux-gnu', M68K, args.m68k_ld, 0x1000,
             [(mode, '-T', 'after.ld') for mode in ['-static', '-pie', '-shared']]),
        ]:
            (root / 'input.s').write_text(source)
            run(['llvm-mc', '-filetype=obj', '-triple', triple, root/'input.s', '-o', root/'input.o'])
            for mode in cases:
                for label, linker in [('GNU', reference), ('bald', candidate)]:
                    image = root/'image'
                    run([linker, root/'input.o', *mode, '-o', image], cwd=root)
                    print(triple, ' '.join(mode), label, inspect(image, page))
                total += 1
    assert total == 7
    print('PASS: 7 reference-qualified cases, 14 links, zero skips. No runtime claim: loader page-range assertions.')


if __name__ == '__main__':
    main()
