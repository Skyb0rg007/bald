#!/usr/bin/env python3
"""Reference and retained links for F314/R1, F315, F309-R1, F289-R3 and F319."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from reference_lld import reference_lld

LAYOUT = b'SECTIONS { . = 0x400000; .text : { *(.text) } .data : ALIGN(0x1000) { *(.data) } }'
SIMPLE = b'.global _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
CALL = b'.global _start\n.text\n_start: call answer; mov %eax,%edi; mov $60,%eax; syscall\n'


def run(argv, cwd, cache='0'):
    environment = dict(os.environ, BALD_CACHE=cache)
    if cache is None:
        environment.pop('BALD_CACHE')
    argv = list(map(os.fspath, argv))
    process = subprocess.run(argv, cwd=cwd, env=environment, capture_output=True, timeout=60)
    return {'command': argv, 'status': process.returncode,
            'stderr': process.stderr.decode(errors='backslashreplace')}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def quote(path):
    return b'"' + os.fsencode(path) + b'"'


def metadata(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, _ = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + index * size)
               for index in range(count)]
    symbols, needed = [], []
    for section in headers:
        if section[1] == 2:
            strings_header = headers[section[6]]
            strings = data[strings_header[4]:strings_header[4] + strings_header[5]]
            for at in range(section[4], section[4] + section[5], section[9]):
                name, _, _, index, _, _ = struct.unpack_from('<IBBHQQ', data, at)
                if name and index:
                    symbols.append(strings[name:].split(b'\0', 1)[0].hex())
        if section[1] == 6:
            strings_header = headers[section[6]]
            strings = data[strings_header[4]:strings_header[4] + strings_header[5]]
            for at in range(section[4], section[4] + section[5], 16):
                tag, value = struct.unpack_from('<QQ', data, at)
                if tag == 1:
                    needed.append(strings[value:].split(b'\0', 1)[0].hex())
    return {'entry': struct.unpack_from('<Q', data, 24)[0],
            'symbols': symbols, 'needed': sorted(needed)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--source', default='unspecified')
    parser.add_argument('--serial', action='store_true', help='Use candidate --no-fork --threads=1 and LLD --threads=1')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    candidate = args.candidate.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    report = {'source': args.source, 'candidate': str(candidate),
              'candidate_sha256': digest(candidate), 'serial': args.serial, 'rows': [],
              'references': {mode: {'path': str(path), 'sha256': digest(path),
                                   'version': subprocess.run([path, '--version'], capture_output=True,
                                                             text=True).stdout.splitlines()[0]}
                             for mode, path in references.items()}}
    with tempfile.TemporaryDirectory(prefix='bald-new-directives-') as directory:
        work = Path(directory)
        drivers = {}
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            drivers[mode] = work / name
            drivers[mode].symlink_to(candidate)

        def assemble(where, name, source):
            (where / (name + '.s')).write_bytes(source)
            result = run(['clang', '-c', name + '.s', '-o', name + '.o'], where)
            assert result['status'] == 0, result
            return where / (name + '.o')

        simple = assemble(work, 'simple', SIMPLE)
        caller = assemble(work, 'caller', CALL)
        extra = assemble(work, 'extra', b'.global anchor\n.text\nanchor: ret\n')
        passive = assemble(work, 'passive', b'.data\n.byte 1\n')
        shutil.copyfile(passive, work / 'BYTE')
        shutil.copyfile(passive, work / 'INCLUDE')
        archive = work / 'libanchor.a'
        assert run(['ar', 'rcs', archive, extra], work)['status'] == 0
        raw = assemble(work, 'raw', b'.global "raw\xff"\n.text\n"raw\xff": ret\n')
        raw_archive = work / 'libraw.a'
        assert run(['ar', 'rcs', raw_archive, raw], work)['status'] == 0
        (work / 'child-body.ld').write_bytes(b'quoted_control = 1;')

        def pair(family, label, directive, mode, route, entry=simple, inputs=(),
                 cwd=work, suffix=LAYOUT, flags=(), symbol=None, wanted=None, accepted=None):
            directive = directive if isinstance(directive, bytes) else directive.encode()
            (cwd / 'nested.ld').write_bytes(directive)
            text = directive if route != 'include' else b'INCLUDE "nested.ld"'
            (cwd / 'layout.ld').write_bytes(text + b'\n' + suffix)
            script_args = ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
            row = {'family': family, 'label': label, 'mode': mode, 'route': route,
                   'directive_hex': directive.hex(), 'script_hex': (text + b'\n' + suffix).hex()}
            fresh_image = None
            candidate_flags = ['--no-fork', '--threads=1'] if args.serial else []
            reference_flags = ['--threads=1'] if args.serial and mode == 'lld' else []
            for name, linker in [('reference', references[mode]), ('candidate', drivers[mode])]:
                image = cwd / (name + '-out')
                image.unlink(missing_ok=True)
                record = run([linker, *(candidate_flags if name == 'candidate' else reference_flags), entry, *flags, *script_args, *inputs, '-o', image], cwd)
                record['published'] = image.exists()
                if record['status'] == 0:
                    record['native_exit'] = run([image], cwd)['status']
                    assert record['native_exit'] in [7, 9, 11, 13], row | {name: record}
                    record['metadata'] = metadata(image)
                    if symbol is not None:
                        record['root_extracted'] = symbol.hex() in record['metadata']['symbols']
                    record['sha256'] = digest(image)
                    if name == 'candidate':
                        fresh_image = image.read_bytes()
                else:
                    assert not image.exists(), row | {name: record}
                row[name] = record
            if accepted is not None:
                assert (row['reference']['status'] == 0) == accepted, row
            assert (row['reference']['status'] == 0) == (row['candidate']['status'] == 0), row
            if row['reference']['status'] == 0:
                assert row['reference']['native_exit'] == row['candidate']['native_exit'], row
                assert row['reference']['metadata']['needed'] == row['candidate']['metadata']['needed'], row
                if symbol is not None:
                    assert row['reference']['root_extracted'] == row['candidate']['root_extracted'], row
                    if wanted is not None:
                        assert row['candidate']['root_extracted'] == wanted, row
            retained_image = cwd / (family + '-retained')
            before = retained_image.read_bytes() if retained_image.exists() else None
            retained = run([drivers[mode], *candidate_flags, entry, *flags, *script_args, *inputs, '-o', retained_image], cwd, None)
            assert (retained['status'] == 0) == (row['candidate']['status'] == 0), row | {'retained': retained}
            if retained['status'] == 0:
                assert retained_image.read_bytes() == fresh_image, row
                assert run([retained_image], cwd)['status'] == row['candidate']['native_exit'], row
            else:
                after = retained_image.read_bytes() if retained_image.exists() else None
                assert after is None or after == before, row
                retained['output_exists'] = retained_image.exists()
                retained['prior_preserved'] = after == before
            row['retained'] = retained
            report['rows'].append(row)

        modes_routes = [(mode, route) for mode in references for route in ['explicit', 'include', 'positional']]
        good, comma, raw_dir, equals = work / 'good', work / 'good,dir', work / os.fsdecode(b'raw\xff,dir'), work / 'good=dir'
        for path, answer in [(good, 11), (comma, 7), (raw_dir, 9), (equals, 13)]:
            path.mkdir()
            obj = assemble(path, 'answer', f'.global answer\n.text\nanswer: mov ${answer},%eax; ret\n'.encode())
            assert run(['ar', 'rcs', path / 'libchoice.a', obj], path)['status'] == 0
        search_cases = [
            ('empty', b'SEARCH_DIR()'), ('two-space', b'SEARCH_DIR(a b)'),
            ('two-quoted', b'SEARCH_DIR("a" "b")'), ('two-comma', b'SEARCH_DIR("a","b")'),
            ('empty-name', b'SEARCH_DIR("")'), ('comma-token', b'SEARCH_DIR(,)'),
            ('comma-name', b'SEARCH_DIR(' + os.fsencode(comma) + b')'),
            ('quoted-comma', b'SEARCH_DIR(' + quote(comma) + b')'),
            ('ordinary', b'SEARCH_DIR(' + quote(good) + b')'),
            ('ordered', b'SEARCH_DIR(' + quote(comma) + b') SEARCH_DIR(' + quote(good) + b')'),
            ('reversed', b'SEARCH_DIR(' + quote(good) + b') SEARCH_DIR(' + quote(comma) + b')'),
            ('raw-quoted', b'SEARCH_DIR(' + quote(raw_dir) + b')'),
            ('equals-unquoted', b'SEARCH_DIR(' + os.fsencode(equals) + b')'),
            ('equals-quoted', b'SEARCH_DIR(' + quote(equals) + b')')]
        for mode, route in modes_routes:
            for label, directive in search_cases:
                # Command-line fallback follows script paths, preserving selected providers.
                fallback = ['-L', comma] if label in ['empty', 'two-space', 'two-quoted', 'two-comma', 'empty-name', 'comma-token'] else []
                pair('search', label, directive + b' INPUT(-lchoice)', mode, route,
                     entry=caller, flags=fallback)
        for value in [13, 7]:
            changed = assemble(comma, 'answer', f'.global answer\n.text\nanswer: mov ${value},%eax; ret\n'.encode())
            assert run(['ar', 'rcs', comma / 'libchoice.a', changed], comma)['status'] == 0
            for mode, route in modes_routes:
                pair('search', f'archive-edit-{value}', b'SEARCH_DIR(' + quote(comma) + b') INPUT(-lchoice)',
                     mode, route, entry=caller)
        extern_cases = ['EXTERN()', 'EXTERN(,)', 'EXTERN(,anchor)', 'EXTERN(anchor,)',
                        'EXTERN(anchor,,anchor)', 'EXTERN(anchor)', 'EXTERN("anchor")',
                        'EXTERN(anchor anchor)', 'EXTERN(anchor,anchor)', '']
        for mode, route in modes_routes:
            for directive in extern_cases:
                pair('extern', directive or 'absent', directive, mode, route,
                     inputs=[archive], symbol=b'anchor', wanted='anchor' in directive)
            pair('extern', 'raw-symbol', b'EXTERN("raw\xff")', mode, route,
                 inputs=[raw_archive], symbol=b'raw\xff', wanted=True)
            for directive in ['AS_NEEDED()', 'AS_NEEDED(extra.o)',
                              'INPUT(AS_NEEDED())', 'INPUT(AS_NEEDED(extra.o))',
                              'GROUP(AS_NEEDED(extra.o))', 'INPUT(AS_NEEDED(AS_NEEDED(extra.o)))', 'INPUT(extra.o)', 'AS_NEEDED = 1;', '"AS_NEEDED" = 1;']:
                pair('as-needed-context', directive, directive, mode, route)
            commands = [('ENTRY', b'(_start)'), ('EXTERN', b'(anchor)'),
                        ('INPUT', b'(extra.o)'), ('SEARCH_DIR', b'("good")'),
                        ('GROUP', b'(extra.o)'), ('ASSERT', b'(1,"control")'),
                        ('INCLUDE', b' child-body.ld')]
            for command, operands in commands:
                for quoted in [False, True]:
                    spelling = command.encode()
                    if quoted:
                        spelling = b'"' + spelling + b'"'
                    pair('quoted-command', command + ('-quoted' if quoted else '-plain'),
                         spelling + operands, mode, route, inputs=[archive])
            pair('quoted-command', 'SECTIONS-quoted', b'"SECTIONS" ' + LAYOUT[len(b'SECTIONS '):], mode, route, suffix=b'')
            pair('quoted-command', 'PHDRS-quoted', b'"PHDRS" { text PT_LOAD FLAGS(5); }', mode, route)
            pair('quoted-command', 'quoted-symbol-controls', b'"ENTRY" = 7; "INPUT" = 9;', mode, route)
            pair('quoted-command', 'quoted-section-body-controls',
                 b'SECTIONS { . = 0x400000; .text : { *(.text) } "ENTRY" : ALIGN(0x1000) { "BYTE"(.data) "INCLUDE"(.text) } }',
                 mode, route, suffix=b'')
        for value in [11, 7]:
            changed = assemble(work, 'extra', f'.global anchor\n.text\nanchor: mov ${value},%eax; ret\n'.encode())
            assert run(['ar', 'rcs', archive, changed], work)['status'] == 0
            for mode, route in modes_routes:
                pair('extern', f'archive-edit-{value}', b'EXTERN(anchor)', mode, route,
                     inputs=[archive], symbol=b'anchor', wanted=True)
        comma_forms = [b'INPUT(a,b)', b'GROUP(a,b)', b'INPUT("a,b")',
                       b'INPUT(AS_NEEDED(a,b))', b'INPUT("a","b")', b'INPUT("a" , "b")',
                       b'INPUT(",")', b'INPUT(,)', b'INPUT(a,)', b'INPUT(a ,)',
                       b'INPUT(a , b)', b'INPUT(,a)', b'INPUT(a,,b)',
                       b'GROUP(AS_NEEDED("a,b"))']
        for mode in references:
            cwd = work / ('comma-' + mode)
            cwd.mkdir()
            for index, (name, value) in enumerate([('a', 11 if mode == 'gnu' else None),
                                                    ('b', None), ('a,b', 7), ('a,', 9),
                                                    (',', 13), ('a,,b', 7)]):
                if value is None:
                    shutil.copyfile(passive, cwd / name)
                else:
                    obj = assemble(cwd, 'comma-provider-' + str(index),
                                   f'.global answer\n.text\nanswer: mov ${value},%eax; ret\n'.encode())
                    shutil.copyfile(obj, cwd / name)
            for route in ['explicit', 'include', 'positional']:
                for form in comma_forms:
                    pair('comma-input', form.decode(), form, mode, route, entry=caller, cwd=cwd)
            for value in [9, 7]:
                for name, selected in [('a,b', value), (',', 11 if value == 9 else 13)]:
                    obj = assemble(cwd, 'changed-provider',
                                   f'.global answer\n.text\nanswer: mov ${selected},%eax; ret\n'.encode())
                    shutil.copyfile(obj, cwd / name)
                for route in ['explicit', 'include', 'positional']:
                    pair('comma-input', f'provider-edit-{value}', b'INPUT(a,b)', mode, route,
                         entry=caller, cwd=cwd, accepted=True)
        for kind in ['object', 'archive', 'dso']:
            cwd = work / kind
            cwd.mkdir()
            provider = assemble(cwd, 'provider', b'.global answer\n.text\nanswer: mov $7,%eax; ret\n')
            keyword = cwd / 'AS_NEEDED'
            if kind == 'object':
                shutil.copyfile(provider, keyword)
            elif kind == 'archive':
                assert run(['ar', 'rcs', keyword, provider], cwd)['status'] == 0
            else:
                assert run([references['lld'], *(['--threads=1'] if args.serial else []), '-shared', '-soname', 'libkeyword.so', provider, '-o', keyword], cwd)['status'] == 0
                (cwd / 'libkeyword.so').symlink_to(keyword.name)
            flags = ['--dynamic-linker', '/lib64/ld-linux-x86-64.so.2', '-rpath', cwd] if kind == 'dso' else []
            suffix = b'SECTIONS { } INSERT AFTER .text;' if kind == 'dso' else LAYOUT
            forms = [b'INPUT("AS_NEEDED")', b'GROUP("AS_NEEDED")',
                     b'INPUT(AS_NEEDED("AS_NEEDED"))', b'INPUT("./AS_NEEDED")',
                     b'INPUT(' + quote(keyword) + b')', b'INPUT(AS_NEEDED)']
            for mode, route in modes_routes:
                for form in forms:
                    pair('keyword-filename-' + kind, form.decode(errors='backslashreplace'), form,
                         mode, route, entry=caller, cwd=cwd, suffix=suffix, flags=flags, accepted=form != b'INPUT(AS_NEEDED)')
                if kind == 'dso':
                    pair('as-needed-dso', 'unused-dropped', b'INPUT(AS_NEEDED("AS_NEEDED"))',
                         mode, route, cwd=cwd, suffix=suffix, flags=flags, accepted=True)
                    pair('as-needed-dso', 'unused-retained', b'INPUT("AS_NEEDED")',
                         mode, route, cwd=cwd, suffix=suffix, flags=flags, accepted=True)
            for value in [11, 7]:
                provider = assemble(cwd, 'provider', f'.global answer\n.text\nanswer: mov ${value},%eax; ret\n'.encode())
                if kind == 'object':
                    shutil.copyfile(provider, keyword)
                elif kind == 'archive':
                    assert run(['ar', 'rcs', keyword, provider], cwd)['status'] == 0
                else:
                    assert run([references['lld'], *(['--threads=1'] if args.serial else []), '-shared', '-soname', 'libkeyword.so', provider, '-o', keyword], cwd)['status'] == 0
                for mode, route in modes_routes:
                    pair('keyword-filename-' + kind, f'provider-edit-{value}', b'INPUT("AS_NEEDED")',
                         mode, route, entry=caller, cwd=cwd, suffix=suffix, flags=flags, accepted=True)
    report['cases'] = len(report['rows'])
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} reference/candidate pairs and retained steps pass")


if __name__ == '__main__':
    main()
