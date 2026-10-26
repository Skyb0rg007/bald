#!/usr/bin/env python3
"""GNU/LLD section-sort, flag and native-filename reference/fresh/retained gate."""
import argparse
import gzip
import hashlib
import itertools
import json
import os
from pathlib import Path
import struct
import shutil
import subprocess

from reference_lld import reference_lld


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(argv, cwd, cache='off'):
    argv = [os.fsencode(arg) for arg in argv]
    result = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=60,
                            env={**os.environ, 'BALD_CACHE': str(cache)})
    return {'argv_hex': [arg.hex() for arg in argv], 'status': result.returncode,
            'stderr_hex': result.stderr.hex(), 'stdout_hex': result.stdout.hex()}


def image_facts(path):
    data = path.read_bytes()
    assert data[:4] == b'\x7fELF' and data[5] == 1
    wide = data[4] == 2
    shoff = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    stride, count, names = struct.unpack_from('<HHH', data, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', data, shoff + stride * index)
               for index in range(count)]
    h = headers[names]
    strings = data[h[4]:h[4] + h[5]]
    names = [strings[h[0]:].split(b'\0', 1)[0] for h in headers]
    payload = {name.decode(): data[h[4]:h[4] + h[5]].hex()
               for name, h in zip(names, headers)
               if name in [b'.chosen', b'.rest', b'.one', b'.two'] and h[5]}
    symbols = {}
    partial = struct.unpack_from('<H', data, 16)[0] == 1
    for h in headers:
        if h[1] != 2:
            continue
        strings = headers[h[6]]
        strings = data[strings[4]:strings[4] + strings[5]]
        for at in range(h[4], h[4] + h[5], h[9]):
            if wide:
                name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, at)
            else:
                name, value, _, _, _, index = struct.unpack_from('<IIIBBH', data, at)
            name = strings[name:].split(b'\0', 1)[0]
            if name.startswith(b'v_') and 0 < index < len(headers):
                symbols[name.decode()] = {'section': names[index].hex(),
                                          'offset': value if partial else value - headers[index][3]}
    return {'payload': payload, 'symbols': symbols,
            'headers': [{'name_hex': name.hex(), 'address': h[3], 'size': h[5], 'flags': h[2]}
                        for name, h in zip(names, headers)]}


class Gate:
    def __init__(self, args):
        self.args, self.rows = args, []
        self.root = args.out.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.lld = Path(args.lld or reference_lld('ld.lld')).absolute()
        self.versions = {}
        for mode, tool in [('gnu', '/usr/bin/ld'), ('lld', self.lld)]:
            version = run([tool, '--version'], self.root)
            assert version['status'] == 0, version
            text = (bytes.fromhex(version['stdout_hex']) + bytes.fromhex(version['stderr_hex'])).decode()
            self.versions[mode] = text.splitlines()[0]
        assert '2.44' in self.versions['gnu'] and '23.1.1' in self.versions['lld'], self.versions
        self.initial_locale = {name: os.environ.get(name) for name in ['LC_ALL', 'LC_CTYPE', 'LANG']}
        self.drivers = {}
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            directory = self.root / ('driver-' + mode)
            directory.mkdir(exist_ok=True)
            driver = directory / name
            driver.unlink(missing_ok=True)
            driver.symlink_to(args.bald.resolve())
            self.drivers[mode] = driver

    def execute(self, image, fixture, width):
        emulator = self.args.qemu_i386 if width == 32 else None
        record = run([emulator, image] if emulator else [image], fixture)
        return record['status'], 'qemu-i386' if emulator else 'native'

    def assemble(self, root, name, source, width=64):
        (root / (name + '.s')).write_bytes(source)
        record = run(['as', '--32' if width == 32 else '--64', name + '.s', '-o', name + '.o'], root)
        assert record['status'] == 0, record
        return (name + '.o').encode()

    def check(self, family, fixture, label, body, inputs, mode, route, partial, width=64, extra=()):
        work = fixture / (mode + '-' + route + ('-partial' if partial else '-final'))
        work.mkdir(exist_ok=True)
        script_inputs = [name for name in inputs if not (label.startswith('implicit:') and name == bytes.fromhex(label.split(':', 1)[1]))]
        prefix = b'INPUT(' + b' '.join(b'"' + name + b'"' for name in script_inputs) + b')\n' if family == 'files' else b''
        body = body.replace(b'.chosen 0x401000 :', b'. = 0x500000; .chosen :')
        script = prefix + b'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } ' + body + b' }\n'
        if family == 'sorts':
            script += b'chosen_size = SIZEOF(.chosen);\n'
        (work / 'included.ld').write_bytes(script)
        (work / 'layout.ld').write_bytes(b'INCLUDE "' + os.fsencode(work / 'included.ld') + b'"\n'
                                         if route == 'include' else script)
        script_path = work / 'layout.ld'
        flags = (['-r'] if partial else []) + (['-m', 'elf_i386'] if width == 32 else [])
        flags += list(extra)
        flags += [script_path] if route == 'positional' else ['-T', script_path]
        row = {'family': family, 'case': label, 'mode': mode, 'route': route,
               'partial': partial, 'width': width, 'script_hex': script.hex(),
               'locale': os.environ.get('LC_ALL'),
               'within_scope': not (family == 'files' and label.startswith('implicit:') and mode == 'gnu' and route == 'positional'),
               'input_argv_hex': [arg.hex() for arg in inputs]}
        retained = work / 'retained'
        prior = retained.read_bytes() if retained.exists() else None
        for arm in ['reference', 'fresh', 'retained']:
            output = work / arm
            if arm != 'retained':
                output.unlink(missing_ok=True)
            tool = (Path('/usr/bin/ld') if mode == 'gnu' else self.lld) if arm == 'reference' else self.drivers[mode]
            process_flags = (['--threads=1'] if mode == 'lld' else []) if arm == 'reference' else ['--no-fork', '--threads=1']
            stats = ['--stats'] if family == 'locale' and arm == 'retained' else []
            record = run([tool, *process_flags, *flags, *stats, *([] if family == 'files' else inputs), '-o', output], fixture,
                         work / 'cache' if arm == 'retained' else 'off')
            record['published'] = output.exists()
            record['flag_warning'] = b'unrecognized INPUT_SECTION_FLAG' in bytes.fromhex(record['stderr_hex'])
            if record['status'] == 0:
                try:
                    record['facts'] = image_facts(output)
                    record['sha256'] = digest(output)
                    if not partial:
                        record['native_exit'], record['runtime_engine'] = self.execute(output, fixture, width)
                    else:
                        linked = work / (arm + '-linked')
                        late_inputs = []
                        if family == 'files' and mode == 'lld' and label.startswith('implicit:'):
                            needed = bytes.fromhex(label.split(':', 1)[1])
                            supplied = b'INPUT("' + needed + b'")\n'
                            consumer_script = work / 'consumer-input.ld'
                            consumer_script.write_bytes(supplied)
                            record['consumer_input_script_hex'] = supplied.hex()
                            late_inputs.append(consumer_script)
                        record['partial_consumer_link'] = run([tool, *process_flags, '-e', '_start', output, *late_inputs, '-o', linked], fixture)
                        if record['partial_consumer_link']['status'] == 0:
                            record['native_exit'], record['runtime_engine'] = self.execute(linked, fixture, width)
                        else:
                            record['inspection_error'] = 'partial output could not be linked into its runtime consumer'
                except (AssertionError, ValueError, struct.error, OSError) as error:
                    record['inspection_error'] = repr(error)
            else:
                record['safe_publication'] = not output.exists() or (arm == 'retained' and output.read_bytes() == prior)
            row[arm] = record
        reference, fresh, retained = [row[arm] for arm in ['reference', 'fresh', 'retained']]
        row['matches'] = ((reference['status'] == 0) == (fresh['status'] == 0) == (retained['status'] == 0))
        if reference['status'] == fresh['status'] == retained['status'] == 0:
            row['matches'] &= all('facts' in record and 'inspection_error' not in record and 'native_exit' in record for record in [reference, fresh, retained])
            if row['matches']:
                for key in ['payload', 'symbols']:
                    row['matches'] &= reference['facts'][key] == fresh['facts'][key] == retained['facts'][key]
                row['matches'] &= fresh['sha256'] == retained['sha256']
                row['matches'] &= reference['flag_warning'] == fresh['flag_warning'] == retained['flag_warning']
                row['matches'] &= reference['native_exit'] == fresh['native_exit'] == retained['native_exit']
                row['matches'] &= reference['native_exit'] >= 0
        else:
            row['matches'] &= all(record.get('safe_publication', True) for record in [reference, fresh, retained])
        self.rows.append(row)
        if not row['matches']:
            print('MISMATCH', family, label, mode, route, 'partial' if partial else 'final', flush=True)

    def variants(self, family, fixture, cases, inputs, width=64, routes=('direct', 'include'), partial=True):
        for mode in ['gnu', 'lld']:
            for route in routes:
                for relocatable in ([False, True] if partial and not self.args.skip_partial else [False]):
                    for label, body, extra in cases:
                        self.check(family, fixture, label, body, inputs, mode, route, relocatable, width, extra)

    def finish(self):
        summary = {}
        for family in sorted({row['family'] for row in self.rows}):
            rows = [row for row in self.rows if row['family'] == family]
            summary[family] = {'cases': len(rows), 'qualified_cases': sum(row['within_scope'] for row in rows),
                               'mismatches': sum(not row['matches'] for row in rows if row['within_scope']),
                               'out_of_scope_observations': sum(not row['within_scope'] for row in rows),
                               'accepted_reference_pairs': sum(row['reference']['status'] == 0 for row in rows if row['within_scope']),
                               'matching_rejections': sum(row['matches'] and row['reference']['status'] != 0 for row in rows if row['within_scope']),
                               'native_executions': sum(row[arm].get('runtime_engine') == 'native' for row in rows for arm in ['reference', 'fresh', 'retained']),
                               'emulated_executions': sum(row[arm].get('runtime_engine') == 'qemu-i386' for row in rows for arm in ['reference', 'fresh', 'retained'])}
        report = {'source': self.args.source, 'binary_sha256': digest(self.args.bald),
                  'reference_sha256': {'gnu': digest(Path('/usr/bin/ld')), 'lld': digest(self.lld)},
                  'qemu_i386_sha256': digest(Path(self.args.qemu_i386)) if self.args.qemu_i386 else None,
                  'reference_version': self.versions, 'initial_locale_environment': self.initial_locale,
                  'scope': 'Exact selected/orphan payload, symbol section/offset, native consumer, publication, fresh/retained bytes; headers retained for inspection, not complete-image reference equality.',
                  'summary': summary, 'rows': self.rows}
        (self.root / 'report.json.gz').write_bytes(gzip.compress((json.dumps(report, indent=2) + '\n').encode(), mtime=0))
        print(json.dumps(summary), flush=True)
        if not self.args.red:
            assert all(row['matches'] for row in self.rows if row['within_scope']), summary


def flags(gate, width=64):
    root = gate.root / ('flags' + str(width)); root.mkdir(exist_ok=True)
    code = (b'.globl _start\n.text\n_start: movzbl v_one,%ebx; movzbl v_two,%ecx; add %ecx,%ebx; mov $1,%eax; int $0x80\n'
            if width == 32 else b'.globl _start\n.text\n_start: movzbl v_one(%rip),%edi; movzbl v_two(%rip),%ecx; add %ecx,%edi; mov $60,%eax; syscall\n')
    code += b'.section .one,"a"\n.globl v_one\nv_one: .byte 2\n.section .two,"aw"\n.globl v_two\nv_two: .byte 5\n'
    inputs = [gate.assemble(root, 'input', code, width)]
    masks = ['', '& SHF_ALLOC', 'SHF_ALLOC &', 'SHF_ALLOC && SHF_WRITE', 'SHF_ALLOC SHF_WRITE',
             'SHF_ALLOC', 'SHF_ALLOC & !SHF_WRITE', '!SHF_WRITE', 'SHF_WRITE',
             '2', '0x2', '3', '!1', '2 & !1', '0x2 & !0x1', '0', '0x0',
             '18446744073709551615', '18446744073709551616', '0x100000000',
             'UNKNOWN', '!UNKNOWN', 'SHF_ALLOC & UNKNOWN', 'SHF_GNU_RETAIN',
             'SHF_COMPRESSED', 'SHF_ALLOC & & SHF_WRITE', '2K', '2h', '0b10', 'SHF_ALLOC']
    cases = [(mask, b'.chosen 0x401000 : { INPUT_SECTION_FLAGS(' + mask.encode() + b') *(.one .two) }', []) for mask in masks]
    for body in [b'*(INPUT_SECTION_FLAGS(SHF_WRITE) .one .two)', b'*(.one INPUT_SECTION_FLAGS(SHF_WRITE) .two)',
                 b'*(.one .two INPUT_SECTION_FLAGS(!SHF_WRITE))',
                 b'KEEP(*(INPUT_SECTION_FLAGS(SHF_ALLOC) .one))',
                 b'*(SORT_BY_NAME(INPUT_SECTION_FLAGS(SHF_ALLOC) .one))',
                 b'KEEP(INPUT_SECTION_FLAGS(SHF_ALLOC) *(.one .two))',
                 b'INPUT_SECTION_FLAGS(SHF_ALLOC) *(EXCLUDE_FILE(none.o) .one .two)',
                 b'INPUT_SECTION_FLAGS(!SHF_WRITE) *(.one) INPUT_SECTION_FLAGS(SHF_WRITE) *(.two)',
                 b'*(.one) INPUT_SECTION_FLAGS(SHF_WRITE) *(.two)',
                 b'*(.one) *(.two INPUT_SECTION_FLAGS(SHF_WRITE))']:
        cases.append((body.decode(), b'.chosen 0x401000 : { ' + body + b' }', []))
    gate.variants('flags', root, cases, inputs, width, partial=width == 64)


def sorts(gate):
    root = gate.root / 'sorts'; root.mkdir(exist_ok=True)
    code = b'.globl _start\n.text\n_start: mov $chosen_size,%ecx; test %ecx,%ecx; mov $7,%edi; jz 1f; movzbl head(%rip),%edi\n1: mov $60,%eax; syscall\n'
    code += b'.section .data.b,"aw"\n.balign 16\n.globl v_b\nv_b: .byte 2\n.section .data.a,"aw"\n.globl v_a\nv_a: .byte 1\n.section .data.c,"aw"\n.balign 4\n.globl v_c\nv_c: .byte 3\n'
    code += b'.section .data.10,"aw"\n.globl v_10\nv_10: .byte 10\n.section .data.5,"aw"\n.globl v_5\nv_5: .byte 5\n'
    inputs = [gate.assemble(root, 'input', code)]
    other = b'.section .data.a,"aw"\n.globl v_a_second\nv_a_second: .byte 41\n.section .data.b,"aw"\n.balign 16\n.globl v_b_second\nv_b_second: .byte 42\n.section .data.5,"aw"\n.globl v_5_second\nv_5_second: .byte 45\n'
    inputs.append(gate.assemble(root, 'second', other))
    wrappers = ['SORT', 'SORT_BY_NAME', 'SORT_BY_ALIGNMENT', 'SORT_BY_INIT_PRIORITY', 'SORT_NONE', 'REVERSE']
    expressions = ['.data.*'] + [word + '(.data.*)' for word in wrappers]
    expressions += [outer + '(' + inner + '(.data.*))' for outer, inner in itertools.product(wrappers, repeat=2)]
    expressions += [outer + '(' + inner + '(REVERSE(.data.*)))' for outer, inner in itertools.product(wrappers[1:3], repeat=2)]
    expressions += ['SORT_BY_NAME(.data.a .data.b)', '.data.a .data.b', 'SORT_BY_NAME(.data.b .data.a)', 'REVERSE(.data.b .data.a)', 'EXCLUDE_FILE(input.o) .data.b .data.a', 'EXCLUDE_FILE(input.o) SORT_BY_NAME(.data.*)', 'SORT_BY_NAME(EXCLUDE_FILE(input.o) .data.b .data.a)', 'SORT_BY_NAME(SORT_BY_ALIGNMENT(.data.a) .data.b)',
                    'SORT_BY_NAME(SORT_BY_ALIGNMENT(SORT_BY_NAME(.data.*)))',
                    'SORT_BY_NAME(.data.a) REVERSE(.data.*)']
    cases = []
    for expression in expressions:
        body = b'.chosen 0x401000 : { head = .; *(' + expression.encode() + b') } .rest : { *(.data.*) }'
        cases.append((expression, body, []))
    for expression in ['.data.*', 'REVERSE(.data.*)', 'SORT_BY_NAME(REVERSE(.data.*))',
                       'REVERSE(SORT_BY_NAME(.data.*))', 'SORT_NONE(.data.*)', 'SORT_BY_INIT_PRIORITY(.data.*)']:
        body = b'.chosen 0x401000 : { head = .; KEEP(*(' + expression.encode() + b')) } .rest : { *(.data.*) }'
        for extra in [['--sort-section=name'], ['--sort-section=alignment'], ['--gc-sections']]:
            cases.append((expression + str(extra), body, extra))
    cases.append(('restore', b'.chosen 0x401000 : { head = .; *(SORT_BY_NAME(.data.*)) }', []))
    gate.variants('sorts', root, cases, inputs)


def files(gate):
    root = gate.root / 'files'; root.mkdir(exist_ok=True)
    names = [b'a\xff.o', b'a\xc3.o', b'a\xef\xbf\xbd.o', br'a\xff.o']
    labels = ['rawff', 'rawc3', 'replacement', 'debug']
    values = [2, 3, 5, 7]
    code = b'.globl _start\n.text\n_start: xor %edi,%edi\n'
    for label in labels:
        code += f'movzbl v_{label}(%rip),%ecx; add %ecx,%edi\n'.encode()
    code += b'mov $60,%eax; syscall\n'
    entry = gate.assemble(root, 'entry', code)
    for name, label, value in zip(names, labels, values):
        assembled = gate.assemble(root, label, f'.section .pick,"aw"\n.globl v_{label}\nv_{label}: .byte {value}\n'.encode())
        (root / os.fsdecode(name)).write_bytes((root / os.fsdecode(assembled)).read_bytes())
    archive = b'lib\xff.a'
    assert run(['ar', 'crs', archive, *names], root)['status'] == 0
    (root / 'ascii-witness.o').write_bytes((root / os.fsdecode(names[0])).read_bytes())
    for archived in [False, True]:
        cases = []
        for name in names + [b'a?.o', b'a*.o']:
            pattern = archive + b':' + name if archived else name
            quoted = b'"' + pattern + b'"'
            for style in ['exact', 'exclude', 'inner-exclude', 'SORT', 'SORT_BY_NAME', 'SORT_NONE', 'REVERSE'] + (['implicit'] if not archived and name in names else []):
                if style in ['exact', 'implicit']: selector = quoted + b'(.pick)'
                elif style == 'exclude': selector = b'EXCLUDE_FILE(' + quoted + b') *(.pick)'
                elif style == 'inner-exclude': selector = b'*(EXCLUDE_FILE(' + quoted + b') .pick)'
                else: selector = style.encode() + b'(' + quoted + b')(.pick)'
                body = b'.chosen 0x401000 : { ' + selector + b' } .rest : { *(.pick) }'
                cases.append((style + ':' + pattern.hex(), body, []))
        for name in names + [b'a?.o', b'a*.o', b'a[!b].o', b'a[[:alpha:]].o']:
            pattern = archive + b':' + name if archived else name
            for style in ['unquoted', 'unquoted-inner-exclude']:
                selector = pattern + b'(.pick)' if style == 'unquoted' else b'*(EXCLUDE_FILE(' + pattern + b') .pick)'
                cases.append((style + ':' + pattern.hex(), b'.chosen 0x401000 : { ' + selector + b' } .rest : { *(.pick) }', []))
        for wrapper in ['SORT_BY_ALIGNMENT', 'SORT_BY_INIT_PRIORITY', 'SORT(SORT_BY_NAME', 'SORT_NONE(SORT_NONE']:
            selector = wrapper.encode() + b'("a*.o")' + (b')' if '(' in wrapper else b'') + b'(.pick)'
            cases.append((wrapper, b'.chosen 0x401000 : { ' + selector + b' } .rest : { *(.pick) }', []))
        cases.append(('restore', b'.chosen 0x401000 : { *(.pick) }', []))
        gate.variants('files', root, cases, [entry, archive] if archived else [entry, *names],
                      routes=('direct', 'include', 'positional'))

    gate.variants('files', root, [('implicit:' + b'ascii-witness.o'.hex(), b'.chosen 0x401000 : { \"ascii-witness.o\"(.pick) } .rest : { *(.pick) }', [])],
                  [entry, b'ascii-witness.o', *names[1:]], routes=('direct', 'include', 'positional'))


def locale_probe(gate):
    root = gate.root / 'locale'; root.mkdir(exist_ok=True)
    code = b'.globl _start\n.text\n_start: movzbl v_unicode(%rip),%edi; movzbl v_ascii(%rip),%ecx; add %ecx,%edi; mov $60,%eax; syscall\n'
    entry = gate.assemble(root, 'entry', code)
    names = ['aé.o'.encode(), b'ab.o']
    for name, label, value in zip(names, ['unicode', 'ascii'], [2, 5]):
        source = gate.assemble(root, label, f'.section .pick,"aw"\n.globl v_{label}\nv_{label}: .byte {value}\n'.encode())
        (root / os.fsdecode(name)).write_bytes((root / os.fsdecode(source)).read_bytes())
    previous = os.environ.get('LC_ALL')
    for pattern in [b'a?.o', b'a[!b].o']:
        body = b'.chosen 0x401000 : { ' + pattern + b'(.pick) } .rest : { *(.pick) }'
        for mode in ['gnu', 'lld']:
            for route in ['direct', 'include', 'positional']:
                last = None
                for locale in ['C', 'C.UTF-8', 'C.UTF-8', 'C', 'C']:
                    os.environ['LC_ALL'] = locale
                    gate.check('locale', root, pattern.decode() + ':' + locale, body, [entry, *names], mode, route, False)
                    row = gate.rows[-1]
                    record = row['retained']
                    record['null_route'] = b'null-link:' in bytes.fromhex(record['stderr_hex'])
                    expected = last is not None and (mode == 'lld' or last == locale)
                    row['expected_null_route'] = expected
                    row['matches'] &= record['null_route'] == expected
                    last = locale
    if previous is None: os.environ.pop('LC_ALL', None)
    else: os.environ['LC_ALL'] = previous


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path)
    parser.add_argument('--source', required=True)
    parser.add_argument('--qemu-i386', default=shutil.which('qemu-i386') or ('/workspace/tooling/qemu-i386/qemu-i386' if Path('/workspace/tooling/qemu-i386/qemu-i386').exists() else None))
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--families', default='flags,sorts,files,locale')
    parser.add_argument('--skip-partial', action='store_true')
    parser.add_argument('--red', action='store_true')
    parser.add_argument('--locale', choices=['C', 'C.UTF-8'])
    args = parser.parse_args()
    if args.locale: os.environ['LC_ALL'] = args.locale
    gate = Gate(args)
    if 'flags' in args.families.split(','):
        flags(gate); flags(gate, 32)
    if 'sorts' in args.families.split(','): sorts(gate)
    if 'files' in args.families.split(','): files(gate)
    if 'locale' in args.families.split(','): locale_probe(gate)
    gate.finish()


if __name__ == '__main__':
    main()
