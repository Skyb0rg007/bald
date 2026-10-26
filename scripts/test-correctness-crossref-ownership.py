#!/usr/bin/env python3
"""Reference-first finite qualification for F324 typed cross-reference ownership."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def run(command, cwd, cache='0'):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True, timeout=90,
                            env={**os.environ, 'BALD_CACHE': str(cache), 'RAYON_NUM_THREADS': '1'})
    return {'command': list(map(str, command)), 'status': result.returncode,
            'stderr_hex': result.stderr.hex(), 'stdout_hex': result.stdout.hex()}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def elf(path):
    """Decode typed ELF sections/symbols/relocations without a linker library."""
    data = path.read_bytes()
    assert data[:4] == b'\x7fELF' and data[5] == 1
    wide = data[4] == 2
    kind, machine = struct.unpack_from('<HH', data, 16)
    if wide:
        offset = struct.unpack_from('<Q', data, 40)[0]
        stride, count, names_index = struct.unpack_from('<HHH', data, 58)
        fmt = '<IIQQQQIIQQ'
    else:
        offset = struct.unpack_from('<I', data, 32)[0]
        stride, count, names_index = struct.unpack_from('<HHH', data, 46)
        fmt = '<IIIIIIIIII'
    headers = [struct.unpack_from(fmt, data, offset + i * stride) for i in range(count)]
    names_header = headers[names_index]
    names = data[names_header[4]:names_header[4] + names_header[5]]
    section_names = [names[h[0]:].split(b'\0', 1)[0].decode() for h in headers]
    symbols, tables = {}, {}
    for index, header in enumerate(headers):
        if header[1] != 2:
            continue
        strings = headers[header[6]]
        strings = data[strings[4]:strings[4] + strings[5]]
        table = []
        for at in range(header[4], header[4] + header[5], header[9]):
            if wide:
                name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', data, at)
            else:
                name, value, size, info, other, section = struct.unpack_from('<IIIBBH', data, at)
            name = strings[name:].split(b'\0', 1)[0].decode()
            symbol = {'name': name, 'value': value, 'size': size, 'type': info & 15,
                      'binding': info >> 4, 'visibility': other & 3, 'section_index': section,
                      'section': section_names[section] if 0 < section < len(headers) else
                                 'ABS' if section == 0xfff1 else 'COMMON' if section == 0xfff2 else 'UNDEF'}
            table.append(symbol)
            if name:
                symbols[name] = symbol
        tables[index] = table
    relocations = []
    for header in headers:
        if header[1] not in [4, 9]:
            continue
        for at in range(header[4], header[4] + header[5], header[9]):
            if wide:
                target_offset, info = struct.unpack_from('<QQ', data, at)
                symbol_index, typ = info >> 32, info & 0xffffffff
                addend = struct.unpack_from('<q', data, at + 16)[0] if header[1] == 4 else None
            else:
                target_offset, info = struct.unpack_from('<II', data, at)
                symbol_index, typ = info >> 8, info & 255
                addend = struct.unpack_from('<i', data, at + 8)[0] if header[1] == 4 else None
            symbol = tables[header[6]][symbol_index]
            relocations.append({'source_section': section_names[header[7]], 'offset': target_offset,
                                'type': typ, 'symbol': symbol, 'addend': addend})
    sections = {name: {'index': i, 'type': h[1], 'flags': h[2], 'address': h[3],
                       'size': h[5], 'bytes_hex': data[h[4]:h[4] + h[5]].hex() if h[1] != 8 else None}
                for i, (name, h) in enumerate(zip(section_names, headers)) if name in ['.entry', '.from', '.to', 'foo', '.pad', '.bss']}
    return {'class': data[4], 'type': kind, 'machine': machine, 'sections': sections,
            'symbols': {n: s for n, s in symbols.items() if n in
                        ['_start', 'pointer', 'obj', 'target', 'middle', '__start_foo', '__stop_foo']},
            'relocations': relocations}


CASES = ['object', 'dot', 'provide-dot', 'hidden-dot', 'alias', 'provide-alias',
         'hidden-alias', 'addr', 'absolute-dot', 'absolute-alias', 'chain',
         'outside-alias', 'cli-alias', 'common', 'cli-common', 'chain-common', 'bound-start', 'bound-stop',
         'absolute-bound', 'discarded-source', 'gc-source', 'empty-source',
         'gc-live', 'discarded-target']


def fixture(case, bits):
    common = case in ['common', 'cli-common', 'chain-common']
    bound = case in ['bound-start', 'bound-stop', 'absolute-bound']
    section = 'foo' if bound else '.to'
    target = '__stop_foo' if case == 'bound-stop' else '__start_foo' if bound else 'target'
    dead = case in ['discarded-source', 'gc-source', 'empty-source']
    operand = 4 if case == 'bound-stop' else 0
    if dead:
        entry = ('mov $60,%eax; mov $7,%edi; syscall' if bits == 64 else
                 'mov $1,%eax; mov $7,%ebx; int $0x80')
    elif bits == 64:
        entry = ('mov pointer(%rip),%rax; lea obj(%rip),%rcx; '
                 f'add ${operand},%rcx; cmp %rcx,%rax; jne fail; '
                 'movl $7,(%rax); mov (%rax),%edi; mov $60,%eax; syscall; '
                 'fail: mov $11,%edi; mov $60,%eax; syscall')
    else:
        entry = ('mov pointer,%eax; mov $obj,%ecx; '
                 f'add ${operand},%ecx; cmp %ecx,%eax; jne fail; '
                 'movl $7,(%eax); mov (%eax),%ebx; mov $1,%eax; int $0x80; '
                 'fail: mov $11,%ebx; mov $1,%eax; int $0x80')
    assembly = '.section .entry,"ax"\n.globl _start\n_start: ' + entry + '\n'
    if case != 'empty-source':
        assembly += '.section .source,"aw"\n.globl pointer\npointer: ' + ('.quad ' if bits == 64 else '.long ') + target + '\n'
    if common:
        assembly += '.comm obj,4,4\n'
    else:
        assembly += '.section ' + ('foo' if bound else '.target') + ',"aw"\n.globl obj\nobj: .long 7\n'
        if case == 'object':
            assembly += '.globl target\n.set target,obj\n'
    assembly += '.section .padding,"aw"\n.long 0\n.section .note.GNU-stack,"",@progbits\n'
    definitions = {
        'dot': 'target = .;', 'provide-dot': 'PROVIDE(target = .);',
        'hidden-dot': 'HIDDEN(target = .);', 'alias': 'target = obj;',
        'provide-alias': 'PROVIDE(target = obj);', 'hidden-alias': 'HIDDEN(target = obj);',
        'addr': f'target = ADDR({section});', 'absolute-dot': 'target = ABSOLUTE(.);',
        'absolute-alias': 'target = ABSOLUTE(obj);', 'chain': 'middle = obj; target = middle;',
        'common': 'target = obj;', 'chain-common': 'middle = obj; target = middle;', 'gc-live': 'target = obj;',
        'discarded-source': 'target = obj;', 'gc-source': 'target = obj;',
        'empty-source': 'target = obj;', 'discarded-target': 'target = obj;',
        'absolute-bound': '__start_foo = ABSOLUTE(ADDR(foo));',
    }
    definition = definitions.get(case, '')
    if case == 'discarded-source':
        source = '/DISCARD/ : { *(.source) }'
    else:
        source = '.from : { *(.source) *(.from) }'
    if case == 'discarded-target':
        destination = '/DISCARD/ : { *(.target) }'
    else:
        destination = f'{section} : {{ {definition} *(.target) *({section}) *(COMMON) }}'
    layout = ('ENTRY(_start) SECTIONS { . = MAX(., 0x400000); .entry : { KEEP(*(.entry)) } '
              '. = MAX(., 0x600000); ' + source + ' . = MAX(., 0x800000); ' + destination +
              ' .pad : { *(.padding) *(.pad) } ' + ('target = obj;' if case == 'outside-alias' else '') + ' }\n')
    flags = ['--defsym=target=obj'] if case in ['cli-alias', 'cli-common'] else []
    if common:
        flags += ['-d']
    if case in ['gc-source', 'gc-live']:
        flags += ['--gc-sections']
    return assembly, layout, flags, section, dead, operand


class Matrix:
    def __init__(self, args):
        self.args, self.rows = args, []
        self.root = args.out.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.refs = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
        self.drivers = {}
        if args.bald:
            for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
                path = self.root / name
                path.unlink(missing_ok=True)
                path.symlink_to(args.bald.resolve())
                self.drivers[mode] = path

    def worker(self, mode, label):
        tool = self.refs[mode] if label == 'reference' else self.drivers[mode]
        flags = ['--threads=1'] if mode == 'lld' and label == 'reference' else []
        if label != 'reference':
            flags = ['--threads=1', '--no-fork']
        return [tool, *flags]

    def cell(self, case, bits, mode, route, phase, restriction):
        assembly, layout, flags, destination, dead, bound_offset = fixture(case, bits)
        name = f'{case}-{bits}-{mode}-{route}-{phase}-{restriction}'
        work = self.root / name
        work.mkdir(exist_ok=True)
        (work / 'input.s').write_text(assembly)
        compiled = run(['as', '--64' if bits == 64 else '--32', 'input.s', '-o', 'input.o'], work)
        assert compiled['status'] == 0, compiled
        input_facts = elf(work / 'input.o')
        # GNU's positional default script captures COMMON in .bss before the
        # appended commands. Restrict that typed section, not an address range.
        if case in ['common', 'cli-common', 'chain-common'] and mode == 'gnu' and route == 'positional' and phase == 'final':
            destination = '.bss'
        directives = {'both': f'NOCROSSREFS(.from {destination})',
                      'to': f'NOCROSSREFS_TO({destination} .from)',
                      'reverse': f'NOCROSSREFS_TO(.from {destination})'}
        for edit, selected in enumerate(['none', restriction, 'none']):
            directive = directives.get(selected, '')
            (work / 'fragment.ld').write_text(directive + '\n' + layout)
            (work / 'script.ld').write_text('INCLUDE fragment.ld\n' if route == 'include' else directive + '\n' + layout)
            script_flags = ['script.ld'] if route == 'positional' else ['-T', 'script.ld']
            commands = ['reference'] if not self.args.bald else ['reference', 'fresh', 'retained']
            row = {'case': case, 'bits': bits, 'mode': mode, 'route': route, 'phase': phase,
                   'restriction': selected, 'edit': edit, 'assembly': assembly,
                   'script': (work / 'script.ld').read_text(), 'fragment': (work / 'fragment.ld').read_text(),
                   'input': input_facts}
            self.rows.append(row)
            for label in commands:
                output = work / label
                previous = output.read_bytes() if output.exists() else None
                if label != 'retained':
                    output.unlink(missing_ok=True)
                command = [*self.worker(mode, label), '-m', 'elf_x86_64' if bits == 64 else 'elf_i386',
                           *(['-r'] if phase == 'partial' else ['--emit-relocs']), *script_flags,
                           *flags, 'input.o', '-o', label]
                record = run(command, work, work / 'cache' if label == 'retained' else '0')
                record['published'] = output.exists()
                row[label] = record
                if record['status']:
                    assert record['stderr_hex'], row
                    assert not output.exists() if label != 'retained' else not output.exists() or output.read_bytes() == previous, row
                else:
                    facts = elf(output)
                    record.update(elf=facts, sha256=digest(output))
                    assert facts['type'] == (1 if phase == 'partial' else 2), row
                    if phase == 'final' and not dead:
                        expected = facts['symbols']['obj']['value'] + bound_offset
                        pointer = bytes.fromhex(facts['sections']['.from']['bytes_hex'])
                        assert int.from_bytes(pointer[:bits // 8], 'little') == expected, row
                    if phase == 'final' and (bits == 64 or self.args.qemu_i386):
                        runtime = [output] if bits == 64 else [self.args.qemu_i386, output]
                        native = run(runtime, work)
                        record['native'] = native
                        assert native['status'] == 7, row
                    if phase == 'partial':
                        # A fresh final consumer uses the same layout with no
                        # restriction; partial ELF is decoded, never executed.
                        (work / 'consumer.ld').write_text(layout.replace('target = obj;', '') if dead else layout)
                        consumer = work / (label + '-consumer')
                        consumer.unlink(missing_ok=True)
                        consumed = run([*self.worker(mode, label), '-m', 'elf_x86_64' if bits == 64 else 'elf_i386',
                                        '-T', 'consumer.ld', *flags, label, '-o', consumer.name], work)
                        record['consumer'] = consumed
                        assert (consumed['status'] == 0) == (case != 'discarded-target'), row
                        if consumed['status']:
                            assert not consumer.exists() and consumed['stderr_hex'], row
                        if consumed['status'] == 0 and (bits == 64 or self.args.qemu_i386):
                            runtime = [consumer] if bits == 64 else [self.args.qemu_i386, consumer]
                            native = run(runtime, work)
                            consumed['native'] = native
                            assert native['status'] == 7, row
                if label == 'reference' and selected == 'none' and case != 'discarded-target':
                    assert record['status'] == 0, row
                if label == 'reference' and not selected.startswith('none') and case == 'object' and phase == 'final':
                    assert (record['status'] != 0) == (selected in ['both', 'to']), row
            if self.args.bald:
                reference, fresh, retained = [row[label] for label in commands]
                assert (reference['status'] == 0) == (fresh['status'] == 0) == (retained['status'] == 0), row
                if fresh['status'] == 0:
                    assert fresh['sha256'] == retained['sha256'], row
                    for name in ['obj', 'target', '__start_foo', '__stop_foo']:
                        def identity(record):
                            facts = record['elf']
                            symbol = facts['symbols'].get(name)
                            if symbol is None:
                                return None
                            section = symbol['section']
                            value = symbol['value']
                            if phase == 'final' and section in facts['sections']:
                                value -= facts['sections'][section]['address']
                            elif (phase == 'final' and section == 'ABS' and
                                  case in ['absolute-dot', 'absolute-alias', 'absolute-bound'] and
                                  name in ['target', '__start_foo']):
                                # This fixture's expression is ABSOLUTE(obj) or
                                # its exact section-start equivalent. Compare
                                # that named-symbol contract across layouts.
                                value -= facts['symbols']['obj']['value']
                            return section, value
                        expected_identity = identity(reference)
                        actual_identity = identity(fresh)
                        if expected_identity != actual_identity:
                            dormant = dead
                            common_policy = (mode == 'lld' and phase == 'partial' and
                                             case in ['common', 'cli-common', 'chain-common'] and
                                             expected_identity is not None and expected_identity[0] == 'COMMON' and
                                             actual_identity is not None and actual_identity[0] == destination)
                            discarded_partial = (mode == 'lld' and phase == 'partial' and case == 'discarded-target')
                            observation = {'name': name, 'reference': expected_identity,
                                           'fresh': actual_identity,
                                           'kind': 'unused-GC-source-symbol' if dormant else
                                                   'partial-COMMON-symbol-table-policy' if common_policy else
                                                   'invalid-discarded-target-partial-symbols' if discarded_partial else
                                                   'live-target-identity-mismatch'}
                            row.setdefault('symbol_identity_observations', []).append(observation)
                            assert dormant or common_policy or discarded_partial, (name, row)
                        assert actual_identity == identity(retained), (name, row)

    def finish(self):
        report = {'build_source': self.args.build_source, 'reference_only': not bool(self.args.bald),
                  'harness_sha256': digest(Path(__file__)),
                  'candidate': str(self.args.bald.resolve()) if self.args.bald else None,
                  'candidate_sha256': digest(self.args.bald) if self.args.bald else None,
                  'references': {mode: {'path': str(path), 'sha256': digest(path),
                                       'version': run([path, '--version'], self.root)} for mode, path in self.refs.items()},
                  'coverage': {'cases': self.args.cases, 'bits': self.args.bits,
                               'routes': self.args.routes, 'phases': self.args.phases,
                               'elf32_runtime': str(self.args.qemu_i386) if self.args.qemu_i386 else 'structural-only'},
                  'passed': not any('failure' in row for row in self.rows),
                  'rows': self.rows}
        with gzip.open(self.root / 'results.json.gz', 'wt') as output:
            json.dump(report, output, indent=2)
        print({'rows': len(self.rows), 'failed_assertions': sum('failure' in row for row in self.rows)}, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, help='Omit for independent reference fixture self-check')
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', default='reference-only')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--cases', default=','.join(CASES))
    parser.add_argument('--bits', choices=['32', '64', 'both'], default='both')
    parser.add_argument('--routes', default='direct,include,positional')
    parser.add_argument('--phases', default='final,partial')
    parser.add_argument('--keep-going', action='store_true')
    parser.add_argument('--qemu-i386', type=Path, default=os.environ.get('BALD_TEST_I386_QEMU'))
    args = parser.parse_args()
    matrix = Matrix(args)
    try:
        for case in args.cases.split(','):
            for bits in ([32, 64] if args.bits == 'both' else [int(args.bits)]):
                for mode in ['gnu', 'lld']:
                    for route in args.routes.split(','):
                        for phase in args.phases.split(','):
                            for restriction in ['both', 'to', 'reverse']:
                                try:
                                    matrix.cell(case, bits, mode, route, phase, restriction)
                                except AssertionError as error:
                                    if matrix.rows:
                                        matrix.rows[-1]['failure'] = str(error)[-2000:]
                                    print('FAILED', case, bits, mode, route, phase, restriction, str(error)[-500:], flush=True)
                                    if not args.keep_going:
                                        raise
    finally:
        matrix.finish()
    assert not any('failure' in row for row in matrix.rows)


if __name__ == '__main__':
    main()
