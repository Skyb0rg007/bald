#!/usr/bin/env python3
"""F328 GNU positional default-script placement and assignment precedence gate."""
import argparse
import importlib.util
import hashlib
import json
import struct
from pathlib import Path

spec = importlib.util.spec_from_file_location('gate', Path(__file__).with_name('test-correctness-version-byte-repairs.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def metadata(image, wanted, sections=()):
    raw = image.read_bytes()
    wide = raw[4] == 2
    offset = struct.unpack_from('<Q' if wide else '<I', raw, 40 if wide else 32)[0]
    size, count, names = struct.unpack_from('<HHH', raw, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', raw, offset + i * size) for i in range(count)]
    strings = headers[names]
    table = raw[strings[4]:strings[4] + strings[5]]
    section_names = [table[h[0]:].split(b'\0', 1)[0].decode() for h in headers]
    result = {'sections': {}, 'symbols': {}}
    for index, header in enumerate(headers):
        if section_names[index] in sections:
            result['sections'][section_names[index]] = {
                'address': header[3], 'size': header[5], 'alignment': header[8],
                'payload': raw[header[4]:header[4] + header[5]].hex(),
            }
        if header[1] != 2:
            continue
        strings = headers[header[6]]
        names = raw[strings[4]:strings[4] + strings[5]]
        for at in range(header[4], header[4] + header[5], header[9]):
            fields = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', raw, at)
            name = names[fields[0]:].split(b'\0', 1)[0].decode()
            if name not in wanted:
                continue
            section = fields[3] if wide else fields[5]
            result['symbols'][name] = {
                'value': fields[4] if wide else fields[1],
                'section': 'ABS' if section == 0xfff1 else section_names[section],
            }
    assert set(result['symbols']) == set(wanted), (image, wanted, result)
    return result


def native(expected):
    def execute(image):
        result = module.run([image])
        assert result.returncode == expected, (image, result.returncode, expected)
    execute.expected = expected
    return execute


def route_flags(route, script, directory, layout=None):
    if route == 'positional':
        return [script]
    if layout:
        script.write_text(layout + script.read_text())
    if route == 'include':
        wrapper = directory / 'include.ld'
        wrapper.write_text(f'INCLUDE {script}\n')
        return ['-T', wrapper]
    return ['-T', script]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--keep-going', action='store_true')
    parser.add_argument('--elf32', action='store_true')
    parser.add_argument('--cli-controls', action='store_true',
                        help='separate audit of preexisting LLD implicit-script/defsym order')
    parser.add_argument('--provide-controls', action='store_true',
                        help='separate audit of preexisting GNU PROVIDE/default binding differences')
    parser.add_argument('--bare-controls', action='store_true', help='F333 bare default-tail cursor oracle')
    args = parser.parse_args()
    gate = module.Gate(args)
    pointer = '.long ' if args.elf32 else '.quad '
    exit_code = 'mov $7,%ebx\nmov $1,%eax\nint $0x80' if args.elf32 else 'mov $7,%edi\nmov $60,%eax\nsyscall'

    def directory(name, assembly):
        result = gate.directory(name, assembly.encode())
        if args.elf32:
            module.checked([gate.assembler, '-m32', '-c', result / 'input.s', '-o', result / 'input.o'])
        return result

    def link(family, mode, directory, edit, flags, wanted, sections=(), execute=None):
        if args.elf32:
            flags = ['-m', 'elf_i386', *flags]
            execute = None
        gate.link(family, mode, directory, edit, flags,
                  lambda image: metadata(image, wanted, sections), execute)
        gate.rows[-1]['native_expected'] = execute.expected if execute else None
        if not execute:
            gate.rows[-1]['execution_boundary'] = 'ELF32 decode only' if args.elf32 else 'unmapped zero-address code or permission-sharing control; decoded only'

    if args.bare_controls:
        from positional_bare_controls import audit
        audit(gate, args, metadata, route_flags, native)
        return

    for mode in ['gnu', 'lld']:
        for route in ['positional', 'direct', 'include']:
            if args.cli_controls:
                continue
            if not args.provide_controls:
                load = 'mov target,%ebx\nmov $1,%eax\nint $0x80' if args.elf32 else 'mov target(%rip),%edi\nmov $60,%eax\nsyscall'
                asm = f'.text\n.globl _start\n_start: {load}\n.data\n.globl obj\nobj: .long 7\n'
                path = directory(f'dot-{mode}-{route}', asm)
                for edit, (cursor, definition) in enumerate([('. = 0x400000;', value) for value in ['target = .;', 'target = ABSOLUTE(.);', 'target = obj;', 'target = ADDR(.data);', 'alias = .; target = alias;', 'target = .;']] + [('', 'target = .;')]):
                    script = path / 'script.ld'
                    script.write_text('ENTRY(_start) SECTIONS { ' + cursor + ' .text : { *(.text) } .data ALIGN(0x1000) : { ' + definition + ' *(.data) } }')
                    flags = route_flags(route, script, path)
                    expected = 127 if mode == 'gnu' and route == 'positional' and edit in [0, 1, 4, 5] else 7
                    link('dot-assignment', mode, path, edit, flags, ['obj', 'target'], ['.text', '.data'], native(expected) if edit != 6 else None)

                asm = f'.text\n.globl _start\n_start: {exit_code}\n{pointer}__start_data,__stop_data,target\n.section data,"aw"\n.globl obj\nobj: .long 7\n'
                path = directory(f'custom-{mode}-{route}', asm)
                for edit, (cursor, address) in enumerate([
                    ('. = 0x400000;', 'ALIGN(0x1000)'),
                    ('. = 0x500000;', 'ALIGN(0x1000)'),
                    ('. = 0x400000;', 'ALIGN(0x1000)'),
                    ('', '0x600000'),
                    ('. = 0x400000;', ''),
                    ('. = 0x400000;', 'ALIGN(0x1000)'),
                    ('', 'ALIGN(0x1000)'),
                ]):
                    script = path / 'script.ld'
                    script.write_text(f'ENTRY(_start) SECTIONS {{ {cursor} .text : {{ *(.text) }} data {address} : {{ *(data) }} target = ADDR(data); }}')
                    flags = route_flags(route, script, path)
                    link('custom-placement', mode, path, edit, flags, ['obj', 'target', '__start_data', '__stop_data'], ['.text', 'data'], native(7) if edit not in [3, 4, 6] else None)

            for name in ['_end', '__bss_start', '_edata', 'end', 'edata', 'etext']:
                asm = f'.text\n.globl _start\n_start: {exit_code}\n{pointer}{name},alias\n.data\n.globl obj\nobj: .long 7\n.bss\n.space 8\n'
                path = directory(f'bound-{mode}-{route}-{name}', asm)
                definitions = [
                    f'{name} = ABSOLUTE(0x1234); alias = {name};',
                    f'{name} = obj; alias = {name};',
                    f'{name} = ABSOLUTE(0x5678); alias = {name};',
                    f'{name} = ABSOLUTE(0x1234); alias = {name};',
                ]
                if args.provide_controls:
                    definitions = [f'PROVIDE({name} = ABSOLUTE(0x1234)); alias = {name};']
                for edit, definition in enumerate(definitions):
                    script = path / 'script.ld'
                    script.write_text(definition)
                    layout = 'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) } }\n'
                    flags = route_flags(route, script, path, layout)
                    if mode == 'lld' and route == 'positional':
                        control = path / 'layout.ld'
                        control.write_text(layout)
                        flags = ['-T', control, *flags]
                    link('bound-precedence', mode, path, edit, flags, [name, 'alias', 'obj'], ['.text', '.data'], native(7))

            if args.provide_controls:
                continue
            for name in ['_end', '__bss_start']:
                asm = f'.text\n.globl _start\n_start: {exit_code}\n{pointer}{name}\n.bss\n.space 8\n'
                path = directory(f'crossref-{mode}-{route}-{name}', asm)
                for edit, rule in enumerate(['', 'NOCROSSREFS(.text .bss)', 'NOCROSSREFS_TO(.bss .text)', 'NOCROSSREFS_TO(.text .bss)', '']):
                    script = path / 'script.ld'
                    script.write_text(f'{rule}\n{name} = ABSOLUTE(0x1234);')
                    layout = 'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } .bss ALIGN(0x1000) : { *(.bss) } }\n'
                    flags = route_flags(route, script, path, layout)
                    if mode == 'lld' and route == 'positional':
                        control = path / 'layout.ld'
                        control.write_text(layout)
                        flags = ['-T', control, *flags]
                    link('bound-crossref', mode, path, edit, flags, [name], ['.text'], native(7))
    if not args.provide_controls:
        for mode in ['gnu', 'lld']:
            for route in ['positional', 'direct', 'include']:
                for name in ['_end', '__bss_start', '_edata']:
                    if not args.cli_controls:
                        for storage, tail in [
                            ('no-bss', '.data\n.globl obj\nobj: .long 7\n'),
                            ('empty-bss', '.data\n.globl obj\nobj: .long 7\n.bss\n.space 0\n'),
                            ('no-data', '.bss\n.globl obj\nobj: .space 8\n'),
                            ('no-storage', '.globl obj\nobj:\n'),
                            ('unaligned-bss', '.data\n.globl obj\nobj: .long 7\n.bss\n.space 1\n'),
                        ]:
                            asm = f'.text\n.globl _start\n_start: {exit_code}\n{pointer}{name},alias\n{tail}'
                            path = directory(f'absent-{mode}-{route}-{name}-{storage}', asm)
                            script = path / 'script.ld'
                            script.write_text(f'{name} = ABSOLUTE(0x1234); alias = {name};')
                            layout = 'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) } }\n'
                            flags = route_flags(route, script, path, layout)
                            if mode == 'lld' and route == 'positional':
                                control = path / 'layout.ld'
                                control.write_text(layout)
                                flags = ['-T', control, *flags]
                            link('absent-bound-storage', mode, path, 0, flags, [name, 'alias', 'obj'], ['.text'], native(7) if mode != 'lld' or storage != 'no-data' else None)

                    if not args.cli_controls:
                        continue
                    asm = f'.text\n.globl _start\n_start: {exit_code}\n{pointer}{name},alias\n.data\n.globl obj\nobj: .long 7\n.bss\n.space 8\n'
                    path = directory(f'cli-{mode}-{route}-{name}', asm)
                    for edit, before in enumerate([True, False, True]):
                        script = path / 'script.ld'
                        script.write_text(f'{name} = ABSOLUTE(0x1234); alias = {name};')
                        layout = 'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) } }\n'
                        flags = route_flags(route, script, path, layout)
                        if mode == 'lld' and route == 'positional':
                            control = path / 'layout.ld'
                            control.write_text(layout)
                            flags = ['-T', control, *flags]
                        option = [f'--defsym={name}=0x5678']
                        flags = option + flags if before else flags + option
                        link('cli-bound-order', mode, path, edit, flags, [name, 'alias', 'obj'], ['.text'], native(7))

    if not args.provide_controls and not args.cli_controls:
        for mode in ['gnu', 'lld']:
            for kind in ['shared', 'pie']:
                for route in ['positional', 'direct', 'include']:
                    for name in ['_end', '__bss_start', '_edata']:
                        asm = f'.text\n.globl _start\n_start: {exit_code}\n.data\n.globl obj\nobj: .long 7\n.bss\n.space 8\n'
                        path = directory(f'output-{mode}-{kind}-{route}-{name}', asm)
                        for edit, expression in enumerate(['ABSOLUTE(0x1234)', 'obj', 'ABSOLUTE(0x1234)']):
                            script = path / 'script.ld'
                            script.write_text(f'{name} = {expression}; alias = {name};')
                            layout = 'ENTRY(_start) SECTIONS { .text 0x1000 : { *(.text) } .data 0x8000 : { *(.data) } .bss 0x9000 : { *(.bss) } }\n'
                            flags = route_flags(route, script, path, layout)
                            flags = [f'-{kind}', '--section-start=.text=0x1000', '--section-start=.data=0x8000', '--section-start=.bss=0x9000', *flags]
                            link('output-mode-bound-policy', mode, path, edit, flags, [name, 'alias'])
                            gate.rows[-1]['execution_boundary'] = 'shared/PIE symbol value and provenance audit; native loading outside scope'
            for name in ['_end', '__bss_start', '_edata']:
                asm = f'.text\n.globl _start\n_start: {exit_code}\n'
                path = directory(f'partial-{mode}-{name}', asm)
                for edit, value in enumerate([0x1234, 0x5678, 0x1234]):
                    script = path / 'script.ld'
                    script.write_text(f'{name} = {value};')
                    link('partial-bound-constants', mode, path, edit, ['-r', script], [name])
                    gate.rows[-1]['execution_boundary'] = 'partial output symbol audit'

    gate.finish()
    report_path = gate.root / 'results.json'
    report = json.loads(report_path.read_text())
    report['runner_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report['runner_mode'] = 'preexisting-provide-controls' if args.provide_controls else 'preexisting-cli-controls' if args.cli_controls else 'F328-explicit-assignment-and-address-programs'
    report['elf32'] = args.elf32
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    if not report['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
