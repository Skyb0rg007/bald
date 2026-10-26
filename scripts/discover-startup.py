#!/usr/bin/env python3
"""Compare GNU STARTUP search and uniqueness with a source-built Bald CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import struct
import tempfile


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, root):
    result = subprocess.run(list(map(str, command)), cwd=root,
                            env=dict(os.environ, BALD_CACHE='0'),
                            capture_output=True, timeout=60)
    return dict(command=list(map(str, command)), status=result.returncode,
                stdout=result.stdout.decode(errors='backslashreplace'),
                stderr=result.stderr.decode(errors='backslashreplace'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--build-source', help='candidate build revision, if different from HEAD')
    parser.add_argument('--mode', choices=['search', 'duplicate'], required=True)
    args = parser.parse_args()
    bald = args.bald.resolve()
    report = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  binary=str(bald), binary_sha256=digest(bald),
                  gnu_version=subprocess.check_output(['ld', '--version'], text=True).splitlines()[0],
                  mode=args.mode, cases=[])
    report['candidate_build_source'] = args.build_source or report['source']
    layout = 'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
    with tempfile.TemporaryDirectory(prefix='bald-startup-discovery-') as temporary:
        root = Path(temporary)
        for route in ['explicit', 'positional']:
            names = (['cwd-conflict', 'cwd-only', 'library-conflict', 'library-only', 'script-only', 'absolute', 'qualified-library', 'no-startup']
                     if args.mode == 'search' else
                     ['single', 'same', 'different', 'missing-second', 'include', 'two-scripts'])
            for name in names:
                case = root / (route + '-' + name)
                case.mkdir()
                (case / 'sub').mkdir()
                (case / 'lib').mkdir()
                for destination, value in [('sub/entry.o', 13), ('entry.o', 11), ('lib/entry.o', 11), ('second.o', 17)]:
                    source = case / (destination + '.s')
                    source.write_text(f'.globl choice\nchoice: mov ${value},%eax; ret\n')
                    compiled = run(['clang', '-c', source, '-o', case / destination], case)
                    assert compiled['status'] == 0, compiled
                (case / 'empty.s').write_text('.globl _start\n_start: call choice; mov %eax,%edi; mov $60,%eax; syscall\n.weak choice\nchoice: mov $7,%eax; ret\n')
                assert run(['clang', '-c', 'empty.s', '-o', 'empty.o'], case)['status'] == 0
                startup = 'entry.o'
                extra = ''
                flags = []
                if args.mode == 'search':
                    if name.startswith('library') or name == 'script-only':
                        (case / 'entry.o').unlink()
                    if name in ['cwd-only', 'library-only']:
                        (case / 'sub/entry.o').unlink()
                    if name.startswith('library'):
                        flags = ['-Llib']
                    if name == 'absolute':
                        startup = str(case / 'entry.o')
                    if name == 'qualified-library':
                        startup = 'lib/entry.o'
                elif name in ['same', 'different', 'missing-second']:
                    second = {'same': 'entry.o', 'different': 'second.o', 'missing-second': 'absent.o'}[name]
                    extra = f'STARTUP({second})\n'
                elif name in ['include', 'two-scripts']:
                    (case / 'second.ld').write_text('STARTUP(second.o)\n')
                    if name == 'include':
                        extra = 'INCLUDE second.ld\n'
                script = ('' if name == 'no-startup' else f'STARTUP({startup})\n') + extra
                (case / 'layout.ld').write_text(layout)
                (case / 'sub/test.ld').write_text(script)
                script_flags = ['-T', 'sub/test.ld'] if route == 'explicit' else ['sub/test.ld']
                if name == 'two-scripts':
                    script_flags += ['-T', 'second.ld'] if route == 'explicit' else ['second.ld']
                row = dict(name=name, route=route, script=script,
                           objects={str(p.relative_to(case)): digest(p) for p in case.rglob('*.o')})
                for label, command in [('gnu', ['ld']), ('bald', [str(bald), '-flavor', 'gnu', '--no-fork'])]:
                    output = case / 'image'
                    output.unlink(missing_ok=True)
                    result = run(command + ['-m', 'elf_x86_64', '-T', 'layout.ld', *flags, *script_flags, 'empty.o', '-o', 'image'], case)
                    result['output_exists'] = output.exists()
                    if result['status'] == 0:
                        assert output.exists(), result
                        result['output_sha256'] = digest(output)
                        payload = output.read_bytes()
                        result['elf_entry'] = struct.unpack_from('<Q', payload, 24)[0]
                        result['elf_phnum'] = struct.unpack_from('<H', payload, 56)[0]
                        result['symbols'] = run(['readelf', '-sW', output], case)['stdout']
                        try:
                            result['native_exit'] = run([output], case)['status']
                        except OSError as error:
                            result['native_error'] = str(error)
                    row[label] = result
                row['mismatch'] = ((row['gnu']['status'] == 0) != (row['bald']['status'] == 0)
                                   or row['gnu'].get('native_exit') != row['bald'].get('native_exit'))
                report['cases'].append(row)
    report['mismatches'] = sum(row['mismatch'] for row in report['cases'])
    report['controls'] = len(report['cases']) - report['mismatches']
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{args.mode}: {report['mismatches']} mismatches, {report['controls']} controls")
    for row in report['cases']:
        print(row['route'], row['name'], 'gnu', row['gnu']['status'], row['gnu'].get('native_exit'),
              'bald', row['bald']['status'], row['bald'].get('native_exit'))


if __name__ == '__main__':
    main()
