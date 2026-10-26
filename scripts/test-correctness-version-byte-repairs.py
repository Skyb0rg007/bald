#!/usr/bin/env python3
"""Finite reference/fresh/retained CLI gate for six version/string/build-ID repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys

from reference_lld import reference_lld

HERE = Path(__file__).resolve().parent
VERSION = runpy.run_path(str(HERE / 'test-correctness-version-bytes.py'))
BUILD_ID = runpy.run_path(str(HERE / 'discover-correctness-gnu-build-id-policy.py'))['build_id']
EXPORTS = runpy.run_path(str(HERE / 'discover-correctness-inline-version.py'))['exports']


def run(command, cache='0'):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': str(cache), 'RAYON_NUM_THREADS': '1'})


def checked(command):
    result = run(command)
    assert result.returncode == 0, (command, result.stderr)
    return result


def sections(image):
    data = image.read_bytes()
    off = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * size) for i in range(count)]
    strings = headers[names]
    names = data[strings[4]:strings[4] + strings[5]]
    return {names[h[0]:].split(b'\0', 1)[0]: data[h[4]:h[4] + h[5]] for h in headers}


def symbols(image):
    data = image.read_bytes()
    off = struct.unpack_from('<Q', data, 40)[0]
    size, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * size) for i in range(count)]
    result = {}
    for header in headers:
        if header[1] != 2:
            continue
        strings = headers[header[6]]
        table = data[strings[4]:strings[4] + strings[5]]
        for at in range(header[4], header[4] + header[5], header[9]):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, at)
            if index:
                result[table[name:].split(b'\0', 1)[0]] = value
    return result


def shared_metadata(image):
    exports, definitions = VERSION['metadata'](image)
    by_index = {index: name for name, (index, _) in definitions.items()}
    functions = EXPORTS(image)
    return {'functions': functions,
            'versions': sorted((name.hex(), [p.hex() for p in parents])
                               for name, (_, parents) in definitions.items()),
            'export_versions': sorted((name.hex(), by_index.get(index & 0x7fff, b'').hex(),
                                       bool(index & 0x8000)) for name, index in exports.items()
                                      if name.hex() in functions)}


def native_shared(image, name, version=None, expected=7):
    code = '''import ctypes,sys
lib=ctypes.CDLL(sys.argv[1]); process=ctypes.CDLL(None)
name=bytes.fromhex(sys.argv[2]); version=bytes.fromhex(sys.argv[3])
lookup=process.dlvsym if version else process.dlsym
lookup.argtypes=[ctypes.c_void_p,ctypes.c_char_p]+([ctypes.c_char_p] if version else [])
lookup.restype=ctypes.c_void_p
address=lookup(lib._handle,name,*([version] if version else []))
assert address
assert ctypes.CFUNCTYPE(ctypes.c_int)(address)()==int(sys.argv[4])
'''
    checked([sys.executable, '-c', code, image.resolve(), name.hex(), (version or b'').hex(), expected])


class Gate:
    def __init__(self, args):
        self.args, self.rows = args, []
        self.root = args.out.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.drivers = {}
        self.assembler = Path(shutil.which('clang'))
        self.refs = {'gnu': Path('/usr/bin/ld'), 'lld': Path(args.lld or reference_lld('ld.lld')).absolute()}
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            driver = self.root / name
            driver.unlink(missing_ok=True)
            driver.symlink_to(args.bald.resolve())
            self.drivers[mode] = driver

    def directory(self, name, assembly):
        directory = self.root / name
        directory.mkdir(exist_ok=True)
        (directory / 'input.s').write_bytes(assembly)
        checked([self.assembler, '-c', directory / 'input.s', '-o', directory / 'input.o'])
        return directory

    def link(self, *args, **kwargs):
        try:
            return self._link(*args, **kwargs)
        except AssertionError as error:
            row = self.rows[-1]
            row['failure'] = str(error)
            print(f"FAILED {row['family']} {row['case']} edit {row['edit']}", flush=True)
            if not getattr(self.args, 'keep_going', False):
                self.finish()
                raise

    def _link(self, family, mode, directory, edit, flags, inspect, execute=None,
             failed_message=None, warning=None):
        outputs = {label: directory / (mode + '-' + label) for label in ['reference', 'fresh', 'retained']}
        row = {'family': family, 'mode': mode, 'case': directory.name, 'edit': edit,
               'scripts_hex': {p.name: p.read_bytes().hex() for p in directory.iterdir()
                               if p.suffix in ['.ld', '.ver', '.rsp']},
               'assembly_hex': (directory / 'input.s').read_bytes().hex()}
        self.rows.append(row)
        previous = outputs['retained'].read_bytes() if outputs['retained'].exists() else None
        for label, output in outputs.items():
            if label != 'retained':
                output.unlink(missing_ok=True)
            tool = self.refs[mode] if label == 'reference' else self.drivers[mode]
            worker_flags = (['--threads=1'] if mode == 'lld' else []) if label == 'reference' else ['--threads=1', '--no-fork']
            command = [tool, *worker_flags, *flags, directory / 'input.o', '-o', output]
            result = run(command, directory / (mode + '.cache') if label == 'retained' else '0')
            record = {'command': list(map(str, command)), 'status': result.returncode,
                      'stderr_hex': result.stderr.hex(), 'published': output.exists()}
            row[label] = record
            if result.returncode == 0:
                assert output.exists(), record
                record['metadata'] = inspect(output)
                record['sha256'] = hashlib.sha256(output.read_bytes()).hexdigest()
                if execute:
                    execute(output)
                    record['native_passed'] = True
            elif label != 'retained':
                assert not output.exists(), record
            else:
                assert not output.exists() or output.read_bytes() == previous, record
            if result.returncode and failed_message is not None:
                assert failed_message in result.stderr, (row, record, failed_message)
            if warning is not None:
                record['style_warning'] = b'unrecognized --build-id style ignored' in result.stderr
                if mode == 'gnu':
                    assert record['style_warning'] == warning, (row, record)
            row[label] = record
        ref, fresh, retained = [row[x] for x in ['reference', 'fresh', 'retained']]
        assert (ref['status'] == 0) == (fresh['status'] == 0) == (retained['status'] == 0), row
        if fresh['status'] == 0:
            assert ref['metadata'] == fresh['metadata'] == retained['metadata'], row
            assert fresh['sha256'] == retained['sha256'], row

    def finish(self):
        summary = {family: {'fresh_pairs': sum(r['family'] == family for r in self.rows),
                            'retained_runs': sum(r['family'] == family for r in self.rows),
                            'retained_edits_after_seed': sum(r['family'] == family and r['edit'] != 0 for r in self.rows)}
                   for family in sorted({r['family'] for r in self.rows})}
        for family, counts in summary.items():
            counts['failed_rows'] = sum(r['family'] == family and 'failure' in r for r in self.rows)
        report = {'build_source': self.args.build_source,
                  'passed': not any('failure' in row for row in self.rows),
                  'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  'assembler': {'path': str(self.assembler),
                                'sha256': hashlib.sha256(self.assembler.read_bytes()).hexdigest(),
                                'version': checked([self.assembler, '--version']).stdout.decode().splitlines()[0]},
                  'worker_policy': {'candidate': ['--threads=1', '--no-fork'],
                                    'reference_lld': ['--threads=1'], 'RAYON_NUM_THREADS': '1'},
                  'candidate': str(self.args.bald.resolve()),
                  'candidate_sha256': hashlib.sha256(self.args.bald.read_bytes()).hexdigest(),
                  'references': {mode: {'path': str(path),
                                       'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                                       'version': checked([path, '--version']).stdout.decode().splitlines()[0]}
                                 for mode, path in self.refs.items()},
                  'summary': summary, 'rows': self.rows}
        (self.root / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(summary, indent=2))


def version(gate):
    for mode in ['gnu', 'lld']:
        for route in ['standalone', 'direct', 'include', 'positional']:
            for label, name, comment in [('ff', b'probe_\xff', b''), ('ff-head', b'\xffprobe', b''),
                                          ('c3', b'\xc3probe', b''), ('c3-tail', b'probe_\xc3', b''),
                                          ('ascii', b'probe_ascii', b''),
                                          ('unicode', 'probe_é'.encode(), b''),
                                          ('replacement', 'probe_\ufffd'.encode(), b''),
                                          ('hash', b'probe_ascii', b'# raw \xff }\n'),
                                          ('block', b'probe_ascii', b'/* raw \xc3 } */')]:
                for glob in [False, True]:
                    # GNU uses ASCII globs over native symbol bytes; LLD also accepts quoted byte globs.
                    selected = name if not glob or mode == 'gnu' else name + b'_suffix'
                    token = (name + b'*' if mode == 'lld' else b'*probe*') if glob else name
                    asm = (b'.text\n.byte 0x90\n.globl "' + selected + b'"\n.type "' + selected +
                           b'",@function\n"' + selected + b'": mov $7,%eax; ret\n'
                           b'.globl decoy\n.type decoy,@function\ndecoy: mov $11,%eax; ret\n'
                           b'.section .note.GNU-stack,"",@progbits\n')
                    directory = gate.directory(f'version-{mode}-{route}-{label}-{glob}', asm)
                    label_bytes = (b'VER_\xc3' if label.startswith('c3') else b'VER_\xff'
                                   if label.startswith('ff') else 'VER_é'.encode() if label == 'unicode'
                                   else 'VER_\ufffd'.encode() if label == 'replacement' else None)
                    ver_token = b'"' + label_bytes + b'"' if mode == 'lld' and label_bytes else b'VER'
                    ver_name = ver_token  # LLD preserves quote bytes in version-node identity.
                    for edit, chosen in enumerate([token, b'decoy', token]):
                        pattern = chosen if glob and mode == 'gnu' and chosen != b'decoy' else b'"' + chosen + b'"'
                        body = comment + ver_token + b' { global: ' + pattern + b'; local: *; };\n'
                        (directory / 'version.ver').write_bytes(body)
                        (directory / 'version.ld').write_bytes(b'VERSION {\n' + body + b'}\n')
                        (directory / 'include.ld').write_bytes(b'INCLUDE "' + os.fsencode(directory / 'version.ld') + b'"\n')
                        flags = {'standalone': ['--version-script', directory / 'version.ver'],
                                 'direct': ['-T', directory / 'version.ld'],
                                 'include': ['-T', directory / 'include.ld'],
                                 'positional': [directory / 'version.ld']}[route]
                        lookup = b'decoy' if chosen == b'decoy' else selected
                        def inspect(path):
                            result = shared_metadata(path)
                            assert result['functions'] == [lookup.hex()], result
                            return result
                        gate.link('VERSION', mode, directory, edit,
                                  ['-shared', '-soname', 'fixture.so', *flags], inspect,
                                  lambda path: native_shared(path, lookup, ver_name, 11 if lookup == b'decoy' else 7))


def grammar(gate):
    bodies = ['', 'plain;', 'global: plain; local: decoy;', 'global: ;', 'local: ;', ';',
              'global: plain;;', 'global: plain; local: ;', 'global:', 'local:',
              'global: plain; local:', 'global: plain; global: decoy;',
              'local: plain; global: decoy;', 'global: plain; local: decoy; global: other;',
              'plain; global: decoy;', 'global: local: decoy;',
              'extern "C++" {};', 'global: extern "C++" {;};',
              'global: extern "C++" {"foo()";;};',
              'global: extern "C++" {"foo()"};',
              'global: extern "C++" {"foo()";}; local: decoy;']
    asm = b'.text\n.byte 0x90\n' + b''.join(
        b'.globl ' + name + b'\n.type ' + name + b',@function\n' + name + b': mov $7,%eax; ret\n'
        for name in [b'probe', b'plain', b'decoy', b'other', b'_Z3foov'])
    asm += b'.section .note.GNU-stack,"",@progbits\n'
    for mode in ['gnu', 'lld']:
        for route in ['standalone', 'direct', 'include']:
            for anonymous in [False, True]:
                directory = gate.directory(f'grammar-{mode}-{route}-{anonymous}', asm)
                for edit, body in enumerate(bodies + ['global: plain; local: decoy;']):
                    text = (('' if anonymous else 'V1') + ' { ' + body + ' };').encode()
                    (directory / 'grammar.ver').write_bytes(text)
                    (directory / 'grammar.ld').write_bytes(b'VERSION {' + text + b'}')
                    (directory / 'include.ld').write_bytes(b'INCLUDE "' + os.fsencode(directory / 'grammar.ld') + b'"')
                    flags = (['--version-script', directory / 'grammar.ver'] if route == 'standalone'
                             else ['-T', directory / ('include.ld' if route == 'include' else 'grammar.ld')])
                    gate.link('version-grammar', mode, directory, edit,
                              ['-shared', '-soname', 'fixture.so', *flags], shared_metadata,
                              lambda path: native_shared(path, b'probe'))
                # LLD's extern-list semicolon is an actual symbol pattern.
                # Defining that name distinguishes binding it from rejecting
                # the syntax or silently discarding an empty declaration.
                directory = gate.directory(f'grammar-{mode}-{route}-{anonymous}-semicolon-defined',
                    asm + b'.text\n.globl ";"\n.type ";",@function\n";": mov $7,%eax; ret\n')
                for edit, body in enumerate(['global: extern "C++" {;};',
                                              'global: extern "C++" {"foo()";;};']):
                    text = (('' if anonymous else 'V1') + ' { ' + body + ' };').encode()
                    (directory / 'grammar.ver').write_bytes(text)
                    (directory / 'grammar.ld').write_bytes(b'VERSION {' + text + b'}')
                    (directory / 'include.ld').write_bytes(b'INCLUDE "' + os.fsencode(directory / 'grammar.ld') + b'"')
                    flags = (['--version-script', directory / 'grammar.ver'] if route == 'standalone'
                             else ['-T', directory / ('include.ld' if route == 'include' else 'grammar.ld')])
                    gate.link('version-grammar', mode, directory, edit,
                              ['-shared', '-soname', 'fixture.so', *flags], shared_metadata,
                              lambda path: native_shared(path, b'probe'))


ENTRY = b'.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,"",@progbits\n'
LAYOUT = b'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } . = 0x401000; .data : { '


def strings(gate):
    values = [('empty', b'', b'\0'), ('ascii', b'hello', b'hello\0'),
              ('unicode', 'café'.encode(), 'café\0'.encode()),
              ('replacement', '\ufffd'.encode(), '\ufffd\0'.encode()),
              ('ff', b'x\xffz', b'x\xffz\0'), ('80', b'x\x80z', b'x\x80z\0'),
              ('c3', b'x\xc3z', b'x\xc3z\0')]
    nul_values = [('nul-first', b'\0ab', b'\0'), ('nul-middle', b'a\0b', b'a\0'),
                  ('nul-last', b'ab\0', b'ab\0'), ('nul-repeated', b'a\0b\0c', b'a\0'),
                  ('escaped-zero', br'a\000b', b'a\0b\0'),
                  ('escaped-byte', br'a\377b', b'a\xffb\0')]
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include']:
            for label, value, expected in values + nul_values:
                directory = gate.directory(f'asciz-{mode}-{route}-{label}', ENTRY)
                for edit, (operand, emitted) in enumerate([(value, expected), (b'changed', b'changed\0'), (value, expected)]):
                    emitted = emitted if mode == 'gnu' else b''
                    # Runtime reads the reference-required suffix offset independently of tail.
                    asm = (b'.globl _start\n.text\n_start: cmpb $0xa5, blob+' + str(1 + len(emitted)).encode() +
                           b'(%rip)\njne fail\nmov $7,%edi\njmp done\nfail: mov $11,%edi\ndone: mov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
                    (directory / 'input.s').write_bytes(asm)
                    checked([gate.assembler, '-c', directory / 'input.s', '-o', directory / 'input.o'])
                    body = b'blob = .; BYTE(0x5a); ASCIZ "' + operand + b'" tail = .; BYTE(0xa5);'
                    (directory / 'body.ld').write_bytes(body)
                    command = body if route == 'direct' else b'INCLUDE "' + os.fsencode(directory / 'body.ld') + b'"'
                    (directory / 'layout.ld').write_bytes(LAYOUT + command + b' } }')
                    def inspect(path):
                        data, names = sections(path)[b'.data'], symbols(path)
                        assert data == b'\x5a' + emitted + b'\xa5', data
                        assert names[b'tail'] - names[b'blob'] == 1 + len(emitted), names
                        return {'data_hex': data.hex(), 'tail_offset': names[b'tail'] - names[b'blob']}
                    gate.link('ASCIZ', mode, directory, edit, ['-T', directory / 'layout.ld'],
                              inspect, lambda path: assert_exit(path))
            for context in ['top', 'body', 'expression']:
                for label, value, _ in values:
                    directory = gate.directory(f'assert-{mode}-{route}-{context}-{label}', ENTRY)
                    for edit, (condition, message) in enumerate([(1, b'initial'), (0, value), (1, value)]):
                        assertion = b'ASSERT(' + str(condition).encode() + b', "' + message + b'")'
                        command = (b'chosen = ' + assertion + b';' if context == 'expression' else assertion + b';')
                        script = (command if context == 'top' else b'') + LAYOUT + b'BYTE(0x41); '
                        script += command if context != 'top' else b''
                        script += b'BYTE(0x5a); } }'
                        (directory / 'body.ld').write_bytes(script)
                        (directory / 'layout.ld').write_bytes(script if route == 'direct' else
                            b'INCLUDE "' + os.fsencode(directory / 'body.ld') + b'"')
                        def inspect(path):
                            data = sections(path)[b'.data']
                            assert data == b'AZ', data
                            return {'data_hex': data.hex()}
                        gate.link('ASSERT', mode, directory, edit, ['-T', directory / 'layout.ld'], inspect,
                                  lambda path: assert_exit(path), failed_message=message if not condition else None)


def assert_exit(path):
    result = run([path])
    assert result.returncode == 7, (path, result.returncode, result.stderr)


def build_ids(gate):
    styles = ['nonexistent', '0x', '0x1', '0x123', '0xgg', '0x12gg', '0X12',
              'none', 'sha1', 'md5', '0x12', '0x1234']
    choices = [[f'--build-id={style}', *(['--fatal-warnings'] if fatal else [])]
               for style in styles for fatal in [False, True]]
    choices += [['--build-id=bad', '--build-id=0x12'], ['--build-id=bad', '--build-id=none'],
                ['--build-id=bad', '--build-id'], ['--build-id=0x12', '--build-id=bad'],
                ['--build-id=bad', '-w'], ['-w', '--build-id=bad'],
                ['--build-id=bad', '--no-warnings'], ['--no-warnings', '--build-id=bad'],
                ['--build-id=bad', '--fatal-warnings', '-w'],
                ['--fatal-warnings', '--build-id=bad', '--no-fatal-warnings']]
    for mode in ['gnu', 'lld']:
        for partial in [False, True]:
            directory = gate.directory(f'build-id-{mode}-{partial}', ENTRY)
            for edit, options in enumerate(choices + [['--build-id=0x12']]):
                (directory / 'options.rsp').write_text(' '.join(options))
                selected = 'sha1'
                for option in options:
                    if option.startswith('--build-id='):
                        selected = option.split('=', 1)[1]
                    elif option == '--build-id':
                        selected = 'sha1'
                valid = selected in ['none', 'sha1', 'md5', '0x12', '0x1234']
                warning = mode == 'gnu' and not valid and not any(o in options for o in ['-w', '--no-warnings'])
                def inspect(path):
                    data = path.read_bytes()
                    kind = struct.unpack_from('<H', data, 16)[0]
                    assert kind == (1 if partial else 2), (path, kind, partial)
                    note = BUILD_ID(data)
                    if selected in ['sha1', 'md5']:
                        assert len(bytes.fromhex(note)) == (20 if selected == 'sha1' else 16)
                        return {'descriptor_length': len(bytes.fromhex(note))}
                    return {'descriptor_hex': note}
                gate.link('build-ID', mode, directory, edit,
                          [*(['-r'] if partial else []), '@' + str(directory / 'options.rsp')],
                          inspect, None if partial else lambda path: assert_exit(path), warning=warning)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--family', choices=['version', 'grammar', 'strings', 'build-id', 'all'], default='all')
    parser.add_argument('--keep-going', action='store_true')
    args = parser.parse_args()
    gate = Gate(args)
    for name, function in [('version', version), ('grammar', grammar), ('strings', strings), ('build-id', build_ids)]:
        if args.family in [name, 'all']:
            function(gate)
    gate.finish()
    if any('failure' in row for row in gate.rows):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
