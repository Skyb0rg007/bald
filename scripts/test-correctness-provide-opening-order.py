#!/usr/bin/env python3
"""GNU positional PROVIDE activation at script opening, including prior weak refs."""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'history', Path(__file__).with_name('test-correctness-positional-defsym-order.py'))
history = importlib.util.module_from_spec(spec)
spec.loader.exec_module(history)
helper = history.module.module


def input_facts(image, wanted):
    raw = image.read_bytes()
    wide = raw[4] == 2
    offset = struct.unpack_from('<Q' if wide else '<I', raw, 40 if wide else 32)[0]
    size, count, names = struct.unpack_from('<HHH', raw, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', raw, offset + i * size)
               for i in range(count)]
    strings = headers[names]
    names = raw[strings[4]:strings[4] + strings[5]]
    section_names = [names[h[0]:].split(b'\0', 1)[0].decode() for h in headers]
    symbols, tables, relocations = [], {}, []
    for index, header in enumerate(headers):
        if header[1] not in (2, 11):
            continue
        strings = headers[header[6]]
        strings = raw[strings[4]:strings[4] + strings[5]]
        table = []
        for at in range(header[4], header[4] + header[5], header[9]):
            fields = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', raw, at)
            name = strings[fields[0]:].split(b'\0', 1)[0].decode()
            table.append(name)
            info, other, section = (fields[1], fields[2], fields[3]) if wide else fields[3:6]
            if name in wanted and header[1] == 2:
                symbols.append({'name': name, 'binding': info >> 4, 'type': info & 15,
                                'visibility': other & 3, 'section_index': section,
                                'value': fields[4] if wide else fields[1]})
        tables[index] = table
    for header in headers:
        if header[1] not in (4, 9):
            continue
        for at in range(header[4], header[4] + header[5], header[9]):
            address, info = struct.unpack_from('<QQ' if wide else '<II', raw, at)
            symbol, kind = (info >> 32, info & 0xffffffff) if wide else (info >> 8, info & 255)
            name = tables[header[6]][symbol]
            if name in wanted:
                relocations.append({'section': section_names[header[7]], 'offset': address,
                                    'type': kind, 'symbol': name,
                                    'addend': struct.unpack_from('<q' if wide else '<i', raw, at + (16 if wide else 8))[0] if header[1] == 4 else None})
    return {'symbols': symbols, 'relocations': relocations,
            'sha256': hashlib.sha256(raw).hexdigest()}


def inspect(image, wanted):
    return history.inspect(image, wanted)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--keep-going', action='store_true')
    parser.add_argument('--elf32', action='store_true')
    args = parser.parse_args()
    gate = helper.Gate(args)
    pointer = '.long' if args.elf32 else '.quad'
    defaults = []
    kinds = ['strong-reloc', 'weak-reloc', 'hidden-reloc', 'strong-declaration',
             'weak-declaration', 'hidden-declaration']

    def case(family, mode, route, order, reference_kind, name, output='exec', namespace=''):
        path = gate.directory(f'{family}-{mode}-{route}-{order}-{reference_kind}-{name}-{output}-{namespace}',
                              b'.section .note.GNU-stack,"",@progbits\n')
        raw_name = '__real__end' if namespace == 'back' else name
        expression = '__real__end' if namespace else name
        declaration = f'.weak {raw_name}\n' if reference_kind.startswith('weak') else f'.globl {raw_name}\n'
        if reference_kind.startswith('hidden'):
            declaration += f'.hidden {raw_name}\n'
        if namespace:
            declaration += '.globl __wrap__end\n.set __wrap__end,0x7777\n'
        code = ('mov pointer_table(%rip),%rcx\npush %rcx\nmov %rsp,%rsi\nmov $1,%eax\nmov $1,%edi\nmov $8,%edx\nsyscall\nmov pointer_table(%rip),%edi\nmov $60,%eax\nsyscall' if not args.elf32
                else 'mov pointer_table,%ebx\nmov $1,%eax\nint $0x80')
        assembly = (f'{declaration}.text\n.globl _start\n_start: {code}\n'
                    f'.data\npointer_table: {pointer} alias\n.long 7\n.bss\n.space 8\n'
                    f'.section .probe,""\n{pointer} alias\n')
        if reference_kind.endswith('reloc'):
            assembly += f'{pointer} {raw_name}\n'
        assembly += '.section .note.GNU-stack,"",@progbits\n'
        (path / 'reference.s').write_text(assembly)
        helper.checked([gate.assembler, *(['-m32'] if args.elf32 else []), '-c',
                        path / 'reference.s', '-o', path / 'reference.o'])
        if args.elf32:
            helper.checked([gate.assembler, '-m32', '-c', path / 'input.s', '-o', path / 'input.o'])
        facts = input_facts(path / 'reference.o', [name, raw_name, 'alias', '__wrap__end'])
        declaration_fact = next(symbol for symbol in facts['symbols'] if symbol['name'] == raw_name)
        assert declaration_fact['section_index'] == 0 and declaration_fact['binding'] in (1, 2), facts
        assert any(r['symbol'] == raw_name for r in facts['relocations']) == reference_kind.endswith('reloc'), facts
        for edit, value in enumerate([0x1234, 0x5678, 0x1234]):
            script, wrapper = path / 'script.ld', path / 'wrapper.ld'
            assignment = f'PROVIDE({name} = {value}); alias = {expression};\n'
            script.write_text(assignment)
            object_flags, script_flags = [path / 'reference.o'], [script]
            if route == 'input-script':
                wrapper.write_text(f'INPUT({script})\n')
                script_flags = [wrapper]
            elif route == 'siblings':
                entries = [path / 'reference.o', script] if order == 'object-first' else [script, path / 'reference.o']
                wrapper.write_text('INPUT(' + ' '.join(map(str, entries)) + ')\n')
                object_flags, script_flags = [], [wrapper]
            elif route == 'parent-commands':
                load = f'INPUT({path / "reference.o"})\n'
                wrapper.write_text(load + assignment if order == 'object-first' else assignment + load)
                object_flags, script_flags = [], [wrapper]
            elif route == 'library':
                library = path / 'libprovide.so'
                library.write_text(assignment)
                script_flags = ['-L', path, '-lprovide']
            elif route in ['include', 'include-sections-body', 'explicit-include']:
                if route == 'include-sections-body':
                    script.write_text('SECTIONS { .extra : { ' + assignment + ' } }\n')
                wrapper.write_text(f'INCLUDE {script}\n')
                script_flags = ['-T', wrapper] if route == 'explicit-include' else [wrapper]
            elif route == 'deferred-parent':
                wrapper.write_text(f'SECTIONS {{ .extra : {{ }} }} INPUT({script})\n')
                script_flags = [wrapper]
            elif route.startswith('entry-'):
                delta = 4 if edit == 1 else 0
                texts = {
                    'entry-addr': f'SECTIONS {{ .marker _end + {delta} : {{ alias = .; }} }}',
                    'entry-at': f'SECTIONS {{ .marker : AT(_end + {delta}) {{ alias = LOADADDR(.marker); }} }}',
                    'entry-assert': f'SECTIONS {{ .marker : {{ }} }} ASSERT(_end == ADDR(.bss) + SIZEOF(.bss), "final"); alias = _end + {delta};',
                }
                script.write_text(texts[route])
            elif route == 'sections-top':
                script.write_text('SECTIONS { .extra : { } }\n' + assignment)
            elif route == 'direct':
                script_flags = ['-T', script]
            flags = object_flags + script_flags if order == 'object-first' else script_flags + object_flags
            if route == 'group':
                flags = ['--start-group', *flags, '--end-group']
            flags = [*(['--wrap=_end'] if namespace else []), *defaults, *flags]
            if args.elf32:
                flags = ['-m', 'elf_i386', *flags]
            if output != 'exec':
                flags = [f'-{output}', *flags]
            expected = []

            def execute(image):
                if image.name.endswith('-reference'):
                    expected.append(history.inspect(image, [name, 'alias'])['symbols']['alias']['value'])
                result = helper.run([image])
                assert result.returncode == expected[0] & 255, (image, result.returncode, expected[0])
                assert result.stdout == expected[0].to_bytes(8, 'little'), (image, result.stdout.hex(), expected[0])

            native = not args.elf32 and output == 'exec' and route not in ['direct', 'explicit-include']
            gate.link(family, mode, path, edit, flags,
                      lambda image: inspect(image, [name, 'alias']),
                      execute if native else None)
            for label in ['reference', 'fresh', 'retained']:
                record = gate.rows[-1].get(label, {})
                if record.get('status') == 0 and 'metadata' in record:
                    record['raw_output_symbols'] = input_facts(Path(record['command'][-1]), [name, 'alias'])['symbols']
            gate.rows[-1]['reference_assembly_hex'] = assembly.encode().hex()
            gate.rows[-1]['raw_reference_input'] = facts
            gate.rows[-1]['execution_boundary'] = 'native full-width alias pointer load, stdout bytes, and exit' if native else 'ELF32/shared/PIE or zero-address explicit-script control; symbol provenance, pointer bytes and pointer relocations'

    for name in ['_end', '_edata', '__bss_start']:
        for order in ['script-first', 'object-first']:
            for reference_kind in kinds:
                case('opening-reference-kind', 'gnu', 'positional', order, reference_kind, name)
    for route in ['input-script', 'siblings', 'parent-commands', 'group', 'library', 'include']:
        for order in ['script-first', 'object-first']:
            for reference_kind in ['strong-reloc', 'weak-declaration']:
                case('opening-topology', 'gnu', route, order, reference_kind, '_end')
    for route in ['sections-top', 'include-sections-body']:
        for name in ['_end', '_edata', '__bss_start']:
            for order in ['script-first', 'object-first']:
                for reference_kind in ['strong-reloc', 'weak-declaration']:
                    case('deferred-opening', 'gnu', route, order, reference_kind, name)
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'explicit-include']:
            for order in ['script-first', 'object-first']:
                case('explicit-opening-control', mode, route, order, 'weak-declaration', '_end')
    for order in ['script-first', 'object-first']:
        case('lld-opening-control', 'lld', 'positional', order, 'weak-declaration', '_end')
        for output in ['shared', 'pie']:
            case('output-opening-control', 'gnu', 'positional', order, 'weak-declaration', '_end', output)
    for order in ['script-first', 'object-first']:
        case('deferred-child-phase', 'gnu', 'deferred-parent', order, 'weak-declaration', '_end')
        for route in ['entry-addr', 'entry-at', 'entry-assert']:
            case('entry-expression-phase', 'gnu', route, order, 'weak-declaration', '_end')
    for namespace in ['away', 'back']:
        for kind in ['weak-declaration', 'weak-reloc']:
            case('wrapped-opening-control', 'gnu', 'positional', 'object-first', kind, '_end', namespace=namespace)

    for sources in [('pure', 'layout'), ('layout', 'pure')]:
        for object_position in range(3):
            path = gate.directory('mixed-' + '-'.join(sources) + '-' + str(object_position),
                                  b'.section .note.GNU-stack,"",@progbits\n')
            wanted = ['_end', 'pure_alias', 'layout_alias']
            code = ('mov $1,%eax\nmov $1,%edi\nlea pointer_table(%rip),%rsi\nmov $24,%edx\nsyscall\nmov $7,%edi\nmov $60,%eax\nsyscall'
                    if not args.elf32 else 'mov $7,%ebx\nmov $1,%eax\nint $0x80')
            assembly = (f'.text\n.globl _start\n_start: {code}\n.data\npointer_table: {pointer} pure_alias,layout_alias,_end\n'
                        f'.bss\n.space 8\n.section .probe,""\n{pointer} pure_alias,layout_alias,_end\n.section .note.GNU-stack,"",@progbits\n')
            (path / 'reference.s').write_text(assembly)
            helper.checked([gate.assembler, *(['-m32'] if args.elf32 else []), '-c', path / 'reference.s', '-o', path / 'reference.o'])
            if args.elf32:
                helper.checked([gate.assembler, '-m32', '-c', path / 'input.s', '-o', path / 'input.o'])
            facts = input_facts(path / 'reference.o', wanted)
            for edit, value in enumerate([0x1234, 0x5678, 0x1234]):
                (path / 'pure.ld').write_text(f'PROVIDE(_end = {value}); pure_alias = _end;\n')
                (path / 'layout.ld').write_text('SECTIONS { .extra : { } } PROVIDE(_end = 0x7777); layout_alias = _end;\n')
                flags = [path / (source + '.ld') for source in sources]
                flags.insert(object_position, path / 'reference.o')
                if args.elf32:
                    flags = ['-m', 'elf_i386', *flags]
                expected = []

                def execute_mixed(image):
                    if image.name.endswith('-reference'):
                        expected.append(bytes.fromhex(inspect(image, wanted)['pointer_bytes']))
                    result = helper.run([image])
                    assert result.returncode == 7 and result.stdout == expected[0], (image, result.returncode, result.stdout.hex(), expected[0].hex())

                gate.link('mixed-source-phase', 'gnu', path, edit, flags,
                          lambda image: inspect(image, wanted), execute_mixed if not args.elf32 else None)
                gate.rows[-1]['reference_assembly_hex'] = assembly.encode().hex()
                gate.rows[-1]['raw_reference_input'] = facts
                gate.rows[-1]['execution_boundary'] = 'native full-width both-alias pointer stdout and exit7' if not args.elf32 else 'ELF32 decoded symbol/provenance/pointer comparison'

    gate.finish()
    report_path = gate.root / 'results.json'
    report = json.loads(report_path.read_text())
    report['runner_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    assert all(row['reference']['status'] == 0 for row in report['rows']), 'unexpected reference rejection'
    assert report['passed'], report['summary']


if __name__ == '__main__':
    main()
