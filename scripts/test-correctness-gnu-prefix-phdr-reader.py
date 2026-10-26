#!/usr/bin/env python3
"""Native GNU positional PHDR-AT prefix readers, including standard .rodata."""
import argparse
import json
from pathlib import Path
import tempfile
from correctness_elf_facts import digest, elf, run


SCRIPT = '''ENTRY(_start) PHDRS { a PT_LOAD AT(0x900000) FLAGS(5); }
MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x4000000
rom : ORIGIN = 0x800000, LENGTH = 0x4000000 }
SECTIONS { .text 0x400000 : AT(0x900000) { *(.text) } >ram :a
.probe 0x500000 : AT(0xa00000) { *(.probe) } >ram
.tail 0x600000 : AT(0xb00000) { *(.tail) } >ram }
check_text = LOADADDR(.text); check_probe = LOADADDR(.probe); check_tail = LOADADDR(.tail);
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path)
    p.add_argument('--qemu-i386', type=Path, required=True)
    p.add_argument('--source', default='reference-only')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--audit', action='store_true')
    a = p.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix='gnu-prefix-reader-') as directory:
        w = Path(directory)
        (w / 'layout.ld').write_text(SCRIPT)
        if a.bald:
            (w / 'ld').symlink_to(a.bald.resolve())
        for bits in [32, 64]:
            for rodata in [False, True]:
                operand = lambda name: name + ('(%rip)' if bits == 64 else '')
                checks = ''.join('movzbl ' + operand(name) + ',%eax;cmp $' + str(value) + ',%eax;jne bad;'
                                 for name, value in ([('literal', 0x33)] if rodata else []) + [('probe', 0x55), ('tail', 0x77)])
                ending = ('mov $7,%edi;jmp finish;bad:mov $99,%edi;finish:mov $60,%eax;syscall'
                          if bits == 64 else 'mov $7,%ebx;jmp finish;bad:mov $99,%ebx;finish:mov $1,%eax;int $0x80')
                assembly = '.globl _start\n.text\n_start:' + checks + ending + '\n'
                assembly += '.section .probe,"aw"\nprobe:.byte 0x55\n.section .tail,"aw"\ntail:.byte 0x77\n'
                if rodata:
                    assembly += '.section .rodata,"a"\nliteral:.byte 0x33\n'
                (w / 'entry.s').write_text(assembly)
                compiled = run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], w)
                assert compiled['status'] == 0, compiled
                row = dict(bits=bits, rodata=rodata, script=SCRIPT, assembly=assembly,
                           input_sha256=digest(w / 'entry.o'))
                tools = [('reference', Path('/usr/bin/ld'))]
                if a.bald:
                    tools += [('fresh', w / 'ld'), ('retained', w / 'ld')]
                for label, tool in tools:
                    image = w / label
                    flags = [] if label == 'reference' else ['--no-fork', '--threads=1', '--incremental']
                    result = run([tool, *flags, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64',
                                  'layout.ld', 'entry.o', '-o', image], w,
                                 w / 'cache' if label == 'retained' else 'off')
                    assert result['status'] == 0, (row, result)
                    result.update(elf=elf(image), sha256=digest(image))
                    result['runtime'] = run([image] if bits == 64 else [a.qemu_i386, image], w)
                    values = [result['elf']['symbols'][name]['value'] for name in ['check_text', 'check_probe', 'check_tail']]
                    if values != [0x400000, 0xa00000, 0xb00000] or result['runtime']['status'] != 7:
                        row.setdefault('discrepancies', []).append(label)
                        assert a.audit, (row, result)
                    row[label] = result
                if a.bald:
                    assert row['fresh']['sha256'] == row['retained']['sha256'], row
                rows.append(row)
    report = dict(source=a.source, candidate_sha256=digest(a.bald) if a.bald else None,
                  reference_sha256=digest('/usr/bin/ld'), qemu_sha256=digest(a.qemu_i386),
                  pairs=len(rows), discrepancies=sum(bool(r.get('discrepancies')) for r in rows), rows=rows)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} standard-prefix PHDR AT native reader pairs; {report["discrepancies"]} discrepancies')


if __name__ == '__main__':
    main()
