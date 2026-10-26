#!/usr/bin/env python3
"""GNU positional -r -d COMMON ownership with independent GNU final consumers."""
import argparse
import json
import os
from pathlib import Path
import tempfile
from correctness_elf_facts import digest, elf, run


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path)
    p.add_argument('--source', default='reference-only')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--audit', action='store_true')
    p.add_argument('--qemu-i386', type=Path, default=os.environ.get('BALD_TEST_I386_QEMU'))
    a = p.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix='common-partial-consumers-') as directory:
        work = Path(directory)
        if a.bald:
            (work / 'ld').symlink_to(a.bald.resolve())
        for bits in [32, 64]:
            emulation = 'elf_i386' if bits == 32 else 'elf_x86_64'
            for route in ['direct', 'include', 'positional']:
                for kind in ['object', 'script-alias', 'chain', 'cli-alias']:
                    for step, size in enumerate([4, 8, 4]):
                        target = 'obj' if kind == 'object' else 'target'
                        if bits == 64:
                            code = ('mov pointer(%rip),%rax; lea obj(%rip),%rcx; cmp %rcx,%rax; jne fail; '
                                    'movl $7,(%rax); mov (%rax),%edi; mov $60,%eax; syscall; '
                                    'fail: mov $11,%edi; mov $60,%eax; syscall')
                        else:
                            code = ('mov pointer,%eax; mov $obj,%ecx; cmp %ecx,%eax; jne fail; '
                                    'movl $7,(%eax); mov (%eax),%ebx; mov $1,%eax; int $0x80; '
                                    'fail: mov $11,%ebx; mov $1,%eax; int $0x80')
                        assembly = ('.text\n.globl _start\n_start: ' + code + '\n.data\npointer: ' +
                                    ('.quad ' if bits == 64 else '.long ') + target + '\n.comm obj,' +
                                    str(size) + ',8\n.section .note.GNU-stack,"",@progbits\n')
                        (work / 'input.s').write_text(assembly)
                        compiled = run(['as', '--' + str(bits), 'input.s', '-o', 'input.o'], work)
                        assert compiled['status'] == 0, compiled
                        definition = {'object': '', 'script-alias': 'target = obj;',
                                      'chain': 'middle = obj; target = middle;', 'cli-alias': ''}[kind]
                        script = 'SECTIONS { .to : { ' + definition + ' *(COMMON) } }'
                        (work / 'fragment.ld').write_text(script)
                        (work / 'script.ld').write_text('INCLUDE fragment.ld' if route == 'include' else script)
                        options = ['script.ld'] if route == 'positional' else ['-T', 'script.ld']
                        if kind == 'cli-alias':
                            options += ['--defsym', 'target=obj']
                        row = dict(bits=bits, route=route, kind=kind, step=step, common_size=size,
                                   assembly=assembly, script=script, input_sha256=digest(work / 'input.o'),
                                   input=elf(work / 'input.o'), assembly_command=compiled)
                        tools = [('reference', Path('/usr/bin/ld'))]
                        if a.bald:
                            tools += [('fresh', work / 'ld'), ('retained', work / 'ld')]
                        for label, tool in tools:
                            image = work / label
                            flags = [] if label == 'reference' else ['--threads=1', '--no-fork']
                            linked = run([tool, *flags, '-m', emulation, '-r', '-d', *options,
                                          'input.o', '-o', image], work,
                                         work / 'cache' if label == 'retained' else 'off')
                            assert linked['status'] == 0, (row, label, linked)
                            linked.update(elf=elf(image), sha256=digest(image))
                            obj = linked['elf']['symbols']['obj']
                            identity = {name: {key: linked['elf']['symbols'][name][key]
                                               for key in ['section', 'value', 'size', 'type', 'binding', 'visibility']}
                                        for name in ['obj', target]}
                            linked['target_identity'] = identity
                            correct = obj['section'] == '.to' and obj['size'] == size
                            if label != 'reference':
                                correct &= identity == row['reference']['target_identity']
                            if not correct:
                                row.setdefault('discrepancies', []).append(label + ' typed COMMON ownership')
                                assert a.audit, row
                            consumer = work / (label + '-gnu-consumer')
                            consumed = run(['/usr/bin/ld', '-m', emulation, image, '-e', '_start', '-o', consumer], work)
                            assert consumed['status'] == 0, (row, label, consumed)
                            consumed.update(elf=elf(consumer), sha256=digest(consumer))
                            if bits == 64 or a.qemu_i386:
                                command = [consumer] if bits == 64 else [a.qemu_i386, consumer]
                                consumed['native'] = run(command, work)
                                assert consumed['native']['status'] == 7, row
                            linked['independent_gnu_consumer'] = consumed
                            row[label] = linked
                        if a.bald:
                            assert row['fresh']['sha256'] == row['retained']['sha256'], row
                        rows.append(row)
    report = dict(source=a.source, candidate_sha256=digest(a.bald) if a.bald else None,
                  reference_sha256=digest('/usr/bin/ld'), comparisons=len(rows),
                  discrepancies=sum(bool(r.get('discrepancies')) for r in rows),
                  qemu_sha256=digest(a.qemu_i386) if a.qemu_i386 else None,
                  elf32_runtime=str(a.qemu_i386) if a.qemu_i386 else 'decoded and independently linked; not executed', rows=rows)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} COMMON partial ownership and independent GNU final consumers; {report["discrepancies"]} discrepancies')


if __name__ == '__main__':
    main()
