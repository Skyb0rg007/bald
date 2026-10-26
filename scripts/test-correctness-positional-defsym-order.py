#!/usr/bin/env python3
"""F334 positional scripts and CLI assignment history, with strict pointer checks."""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'positional', Path(__file__).with_name('test-correctness-positional-augmentation.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def inspect(image, wanted):
    decoded = module.metadata(image, wanted, ['.probe'])
    decoded['pointer_bytes'] = decoded.pop('sections')['.probe']['payload']
    raw = image.read_bytes()
    wide = raw[4] == 2
    offset = struct.unpack_from('<Q' if wide else '<I', raw, 40 if wide else 32)[0]
    size, count, names = struct.unpack_from('<HHH', raw, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', raw, offset + i * size)
               for i in range(count)]
    strings = headers[names]
    table = raw[strings[4]:strings[4] + strings[5]]
    section_names = [table[h[0]:].split(b'\0', 1)[0] for h in headers]
    relocations = []
    for header in headers:
        if header[1] not in (4, 9) or section_names[header[7]] != b'.probe':
            continue
        symtab = headers[header[6]]
        names = headers[symtab[6]]
        names = raw[names[4]:names[4] + names[5]]
        for at in range(header[4], header[4] + header[5], header[9]):
            address, info = struct.unpack_from('<QQ' if wide else '<II', raw, at)
            symbol, kind = (info >> 32, info & 0xffffffff) if wide else (info >> 8, info & 255)
            name_at = struct.unpack_from('<I', raw, symtab[4] + symbol * symtab[9])[0]
            name = names[name_at:].split(b'\0', 1)[0].decode()
            addend = struct.unpack_from('<q' if wide else '<i', raw, at + (16 if wide else 8))[0] if header[1] == 4 else None
            relocations.append([address, kind, name, addend])
    decoded['relocations'] = relocations
    return decoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--keep-going', action='store_true')
    parser.add_argument('--elf32', action='store_true')
    args = parser.parse_args()
    gate = module.module.Gate(args)
    pointer = '.long' if args.elf32 else '.quad'
    assembly = f'.text\n.globl _start\n_start: ret\n.data\n.globl obj\nobj: .long 7\n.section .probe,""\n{pointer} x,a,b,c\n'

    def directory(name):
        path = gate.directory(name, assembly.encode())
        if args.elf32:
            module.module.checked([gate.assembler, '-m32', '-c', path / 'input.s', '-o', path / 'input.o'])
        return path

    def link(name, mode, path, edit, flags, wanted=('x', 'a', 'b', 'c'), execute=None):
        if args.elf32:
            flags = ['-m', 'elf_i386', *flags]
        gate.link(name, mode, path, edit, flags, lambda image: inspect(image, wanted), execute)
        gate.rows[-1]['execution_boundary'] = 'native pointer load and exit' if execute else 'symbol provenance, nonallocated pointer bytes, and pointer relocations; no native execution'

    # Every route opens an implicit script through a distinct input producer.
    for route in ['positional', 'include', 'library', 'input', 'group', 'direct']:
        for placement in ['before', 'after', 'repeated']:
            for kind in ['exec', 'shared', 'pie']:
                path = directory(f'{route}-{placement}-{kind}')
                script = path / 'script.ld'
                wrapper = path / 'wrapper.ld'
                for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
                    script.write_text(f'x = {value}; a = x; b = a; c = b;\n')
                    if route == 'positional':
                        flags = [script]
                    elif route == 'include':
                        wrapper.write_text(f'INCLUDE {script}\n')
                        flags = [wrapper]
                    elif route == 'library':
                        library = path / 'liborder.so'
                        library.write_text(script.read_text())
                        flags = ['-L', path, '-lorder']
                    elif route == 'input':
                        wrapper.write_text(f'INPUT({script})\n')
                        flags = [wrapper]
                    elif route == 'group':
                        flags = ['--start-group', script, '--end-group']
                    else:
                        flags = ['-T', script]
                    definition = ['--defsym=x=0x5678']
                    if placement == 'before':
                        flags = definition + flags
                    elif placement == 'after':
                        flags += definition
                    else:
                        flags = ['--defsym=x=1', '--defsym=a=x', *flags,
                                 '--defsym=x=0x5678', '--defsym=b=a', '--defsym=c=(x+3)']
                    if kind != 'exec':
                        flags = [f'-{kind}', *flags]
                    link('assignment-history', 'lld', path, edit, flags)

    for route in ['positional', 'include', 'direct']:
        for scenario in ['forward-alias', 'self-update']:
            path = directory(f'{scenario}-{route}')
            script = path / 'script.ld'
            for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
                if scenario == 'forward-alias':
                    script.write_text(f'x = {value}; b = a; c = x;\n')
                    before, after = ['--defsym=a=x'], ['--defsym=x=0x5678']
                else:
                    script.write_text(f'x = {value}; a = x; b = a; c = b;\n')
                    before, after = [], ['--defsym=x=(x+1)', '--defsym=x=(x+2)']
                flags = [script]
                if route == 'include':
                    wrapper = path / 'wrapper.ld'
                    wrapper.write_text(f'INCLUDE {script}\n')
                    flags = [wrapper]
                elif route == 'direct':
                    flags = ['-T', script]
                link('forward-and-self-history', 'lld', path, edit, [*before, *flags, *after])

    for route in ['positional', 'include', 'library', 'group', 'mixed-direct']:
        path = directory(f'multiple-{route}')
        first, second = path / 'first.ld', path / 'second.ld'
        for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
            first.write_text(f'x = {value}; a = x;\n')
            second.write_text('b = x; x = 0x7777; c = x;\n')
            first_flags, second_flags = [first], [second]
            if route == 'include':
                wrapper = path / 'wrapper.ld'
                wrapper.write_text(f'INCLUDE {first}\n')
                first_flags = [wrapper]
            elif route == 'library':
                library = path / 'liborder.so'
                library.write_text(first.read_text())
                first_flags = ['-L', path, '-lorder']
            elif route == 'group':
                first_flags = ['--start-group', first]
                second_flags = [second, '--end-group']
            elif route == 'mixed-direct':
                first_flags = ['-T', first]
            flags = [*first_flags, '--defsym=x=0x5678', *second_flags, '--defsym=x=0x9999']
            link('multiple-script-history', 'lld', path, edit, flags)

    for route in ['positional', 'include', 'library', 'group', 'direct', 'direct-deferred-output', 'direct-deferred-lookup', 'positional-after-input', 'direct-after-input']:
        path = directory(f'nested-{route}')
        parent, first, second = path / 'parent.ld', path / 'first.ld', path / 'second.ld'
        for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
            first.write_text(f'x = {value};\n')
            second.write_text('x = 0x7777;\n')
            parent.write_text(f'x = 1; a = x; INPUT({first}) b = x; INPUT({second}) c = x;\n')
            if route.endswith('after-input'):
                parent.write_text(f'INPUT({first}) a = x; b = a; c = b;\n')
            if route.startswith('direct-deferred'):
                parent.write_text(parent.read_text() + f'OUTPUT({path / "ignored"})\n')
            flags = [parent]
            if route == 'include':
                wrapper = path / 'wrapper.ld'
                wrapper.write_text(f'INCLUDE {parent}\n')
                flags = [wrapper]
            elif route == 'library':
                library = path / 'liborder.so'
                library.write_text(parent.read_text())
                flags = ['-L', path, '-lorder']
            elif route == 'group':
                flags = ['--start-group', parent, '--end-group']
            elif route.startswith('direct'):
                flags = ['-T', parent]
                if route == 'direct-deferred-lookup':
                    flags = ['-L', path, '-T', parent.name]
            link('nested-input-history', 'lld', path, edit, [*flags, '--defsym=x=0x5678'])

    # Layout commands and assignment commands share one ordered program.
    for route in ['positional', 'direct-plus-positional']:
        path = directory(f'layout-{route}')
        script, layout = path / 'script.ld', path / 'layout.ld'
        for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
            layout_text = 'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
            assignment = f'x = {value}; a = x; b = a; c = b;\n'
            if route == 'positional':
                script.write_text(layout_text + assignment)
                flags = [script]
            else:
                layout.write_text(layout_text)
                script.write_text(assignment)
                flags = ['-T', layout, script]
            flags += ['--defsym=x=0x5678']
            link('layout-history', 'lld', path, edit, flags)

    # Historical aliases also retain section provenance when a later CLI
    # definition changes an address into an absolute value, or conversely.
    for scenario in ['early-place', 'late-place', 'late-expression']:
        for kind in ['exec', 'shared', 'pie']:
            path = directory(f'provenance-{scenario}-{kind}')
            script = path / 'script.ld'
            for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
                early = 'obj' if scenario == 'early-place' else str(value)
                script.write_text(f'x = {early}; a = x; b = a; c = b;\n')
                late = str(value) if scenario == 'early-place' else 'obj' if scenario == 'late-place' else '(obj+3)'
                flags = ['--section-start=.text=0x400000', '--section-start=.data=0x800000',
                         script, f'--defsym=x={late}']
                if kind != 'exec':
                    flags = [f'-{kind}', *flags]
                link('assignment-provenance', 'lld', path, edit, flags)

    for placement in ['before', 'after', 'repeated']:
        path = directory(f'partial-{placement}')
        script = path / 'script.ld'
        for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
            script.write_text(f'x = {value}; a = 3; b = 4; c = 5;\n')
            before = ['--defsym=x=1'] if placement in ['before', 'repeated'] else []
            after = ['--defsym=x=0x5678'] if placement in ['after', 'repeated'] else []
            link('constant-partial-history', 'lld', path, edit, ['-r', *before, script, *after])

    if not args.elf32:
        for load, offset in [('final', 0), ('historical-alias', 8)]:
            native_assembly = ('.text\n.globl _start\n_start: mov pointer_table+' + str(offset) +
                               '(%rip),%edi\nmov $60,%eax\nsyscall\n.data\npointer_table: .quad x,a,b,c\n' +
                               '.section .probe,""\n.quad x,a,b,c\n')
            path = gate.directory(f'native-{load}', native_assembly.encode())
            script = path / 'script.ld'
            for edit, value in enumerate([0x1234, 0x2468, 0x1234]):
                script.write_text(f'x = {value}; a = x; b = a; c = b;\n')
                expected = 0x78 if offset == 0 else value & 255
                link('native-pointer-history', 'lld', path, edit, [script, '--defsym=x=0x5678'],
                     execute=module.native(expected))

    gate.finish()
    report_path = gate.root / 'results.json'
    report = json.loads(report_path.read_text())
    report['runner_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    assert all(row['reference']['status'] == 0 for row in report['rows']), 'unexpected reference rejection'
    assert report['passed'], report['summary']


if __name__ == '__main__':
    main()
