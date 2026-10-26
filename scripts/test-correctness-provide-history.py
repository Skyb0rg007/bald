#!/usr/bin/env python3
"""F332 positional conditional definitions: exact binding values, owners and pointers."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location('positional', Path(__file__).with_name('test-correctness-positional-augmentation.py'))
positional = importlib.util.module_from_spec(spec)
spec.loader.exec_module(positional)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--keep-going', action='store_true')
    parser.add_argument('--elf32', action='store_true')
    parser.add_argument('--partial-provide-audit', action='store_true',
                        help='retain unsupported positional -r PROVIDE admission as a separate audit')
    parser.add_argument('--shared-preemption-audit', action='store_true',
                        help='retain preemptable shared pointer initialization as a separate audit')
    args = parser.parse_args()
    gate = positional.module.Gate(args)
    pointer = '.long ' if args.elf32 else '.quad '
    exit_code = 'mov $7,%ebx\nmov $1,%eax\nint $0x80' if args.elf32 else 'mov $7,%edi\nmov $60,%eax\nsyscall'
    layout = 'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) *(COMMON) } }\n'

    def case(family, mode, route, name, definitions, *, flags=(), object_definition='', storage='.long 7', bss='.space 8', references=True, split_definition=False):
        marker = f'obj: {storage}' if storage else '.set obj, 0x7654'
        inline_definition = '' if split_definition else object_definition
        target = name if references else 'alias'
        wanted = [name, 'alias', 'obj'] if references else ['alias', 'obj']
        path = gate.directory(f'{family}-{mode}-{route}-{name}-' + '-'.join(str(f).replace('/', '_') for f in flags),
                              f'.text\n.globl _start\n_start: {exit_code}\n{pointer}{target},alias\n.data\n.globl obj\n{marker}\n.bss\n{bss}\n.data\n{inline_definition}\n'.encode())
        if args.elf32:
            positional.module.checked([gate.assembler, '-m32', '-c', path / 'input.s', '-o', path / 'input.o'])
        extra_inputs = []
        if split_definition:
            (path / 'definition.s').write_text('.data\n' + object_definition + '\n')
            positional.module.checked([gate.assembler, *(['-m32'] if args.elf32 else []), '-c',
                                       path / 'definition.s', '-o', path / 'definition.o'])
            extra_inputs = [path / 'definition.o']
        relocations = positional.module.checked(['readelf', '-rW', path / 'input.o']).stdout.decode()
        for edit, definition in enumerate(definitions):
            script = path / 'script.ld'
            script.write_text(definition)
            script_flags = positional.route_flags(route, script, path, layout)
            if mode == 'lld' and route == 'positional':
                control = path / 'layout.ld'
                control.write_text(layout)
                script_flags = ['-T', control, *script_flags]
            width = ['-m', 'elf_i386'] if args.elf32 else []
            gate.link(family, mode, path, edit, [*width, *flags, *script_flags, *extra_inputs],
                      lambda image: positional.metadata(image, wanted, ['.text', '.data']),
                      None if args.elf32 or '-shared' in flags or '-pie' in flags or '-r' in flags else positional.native(7))
            gate.rows[-1]['input_relocations'] = relocations
            if split_definition:
                gate.rows[-1]['definition_assembly_hex'] = (path / 'definition.s').read_bytes().hex()
                gate.rows[-1]['definition_object_sha256'] = hashlib.sha256((path / 'definition.o').read_bytes()).hexdigest()

    names = ['_end', 'end', '_edata', 'edata', '__bss_start', '_etext', 'etext', '__etext']
    for mode in ['gnu', 'lld']:
        for route in ['positional', 'direct', 'include']:
            for name in names:
                case('conditional-expression', mode, route, name,
                     [f'PROVIDE({name} = {expression}); alias = {name};' for expression in
                      ['ABSOLUTE(0x1234)', 'obj', '.', 'ABSOLUTE(0x5678)', 'ABSOLUTE(0x1234)']])
    for name in names:
        case('conditional-history', 'gnu', 'positional', name, [
            f'PROVIDE({name} = 0x1234); alias = {name};',
            f'{name} = 0x5678; PROVIDE({name} = 0x1234); alias = {name};',
            f'PROVIDE({name} = 0x1234); alias = {name}; {name} = 0x5678;',
            f'PROVIDE({name} = 0x1234); alias = {name};',
            f'alias = {name};',
            f'alias = {name}; PROVIDE({name} = 0x1234);',
            f'alias = {name}; {name} = 0x5678;'])
        case('conditional-page', 'gnu', 'positional', name,
             [f'PROVIDE({name} = 0x1234); alias = {name};',
              f'PROVIDE({name} = obj); alias = {name};'], flags=['-z', 'max-page-size=8192'])
        for label, storage, bss in [('absent', '', ''), ('empty-data', '', '.space 9'), ('unaligned', '.space 3', '.space 11')]:
            case(f'conditional-storage-{label}', 'gnu', 'positional', name,
                 [f'PROVIDE({name} = 0x1234); alias = {name};',
                  f'PROVIDE({name} = obj); alias = {name};'], storage=storage, bss=bss)
        for label, definition in [('absolute', f'.globl {name}\n.set {name},0x7654'),
                                  ('section', f'.globl {name}\n{name}: .long 3'),
                                  ('common', f'.comm {name},16,8')]:
            case(f'conditional-object-{label}', 'gnu', 'positional', name,
                 [f'PROVIDE({name} = 0x1234); alias = {name};'], object_definition=definition)
            case(f'conditional-object-split-{label}', 'gnu', 'positional', name,
                 [f'PROVIDE({name} = 0x1234); alias = {name};'], object_definition=definition, split_definition=True)
    for name in names:
        case('conditional-ineligible-expression', 'gnu', 'positional', name,
             [f'PROVIDE({name} = expression_not_defined); alias = {name};',
              f'PROVIDE({name} = obj / 0); alias = {name};',
              f'PROVIDE({name} = 1 / 0); alias = {name};',
              f'PROVIDE({name} = 0x1234); alias = {name};'])
    for name in names:
        case('conditional-unused', 'gnu', 'positional', name,
             [f'PROVIDE({name} = 0x1234); alias = DEFINED({name});',
              f'PROVIDE({name} = 0x5678); alias = DEFINED({name}) ? {name} : 0;',
              f'PROVIDE({name} = 0x1234); alias = DEFINED({name});'], references=False)
    for mode in ['gnu', 'lld']:
        for route in ['positional', 'direct', 'include']:
            for name in names:
                definitions = [f'PROVIDE({name} = {value}); alias = {name};' for value in ['0x1234', '0x5678']]
                if route == 'positional' and not args.partial_provide_audit:
                    definitions = [f'{name} = {value}; alias = {value};' for value in ['0x1234', '0x5678']]
                case('conditional-partial', mode, route, name, definitions, flags=['-r'])
    for name in names:
        case('conditional-shared-history', 'gnu', 'positional', name,
             [f'PROVIDE({name} = 0x1234); alias = {name};',
              f'alias = {name}; PROVIDE({name} = 0x5678);',
              f'{name} = 0x9abc; PROVIDE({name} = 0x1234); alias = {name};',
              f'PROVIDE({name} = 0x1234); alias = {name};'], flags=['-shared', '-Bsymbolic'])
    for mode in ['gnu', 'lld']:
        for route in ['positional', 'direct', 'include']:
            for name in names:
                case('conditional-shared-guard', mode, route, name,
                     [f'{name} = ABSOLUTE(0x1234); PROVIDE({name} = obj); alias = {name};',
                      f'{name} = ABSOLUTE(0x5678); PROVIDE({name} = 0x1234); alias = {name};'],
                     flags=['-shared'] if args.shared_preemption_audit else ['-shared', '-Bsymbolic'])
    gate.finish()
    report_path = gate.root / 'results.json'
    report = json.loads(report_path.read_text())
    report['runner_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report['elf32'] = args.elf32
    report['partial_provide_admission_audit'] = args.partial_provide_audit
    report['shared_preemption_audit'] = args.shared_preemption_audit
    report['scope'] = 'GNU executable conditional default-bound histories; explicit GNU/LLD scripts, shared explicit-definition guards and object-definition controls'
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    assert report['passed'], report['summary']


if __name__ == '__main__':
    main()
