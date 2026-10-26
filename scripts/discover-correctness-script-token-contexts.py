#!/usr/bin/env python3
"""Retain full-link evidence for OUTPUT_ARCH and quoted file-token handling."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command, cwd=None):
    return subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                          timeout=60, env={**os.environ, 'BALD_CACHE': '0'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', choices=['arch', 'file'], required=True)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    spellings = ['i386:x86-64', '"i386:x86-64"',
                 '/* before */ i386:x86-64', 'i386:x86-64 /* after */',
                 'i386:x86-64 /* ) */', 'i386:x86-64 # after\n',
                 '  i386:x86-64  ', 'not_an_architecture', 'not-x86-64-target',
                 'i386:x86-64 extra', 'i386:x86-64, i386:x86-64', '"i386:x86-64)"']
    if args.suite == 'file':
        spellings = ['INPUT("AS_NEEDED")', 'GROUP("AS_NEEDED")',
                     'INPUT(AS_NEEDED("AS_NEEDED"))',
                     'INPUT("./AS_NEEDED")', 'INPUT("ordinary.o")',
                     'GROUP(AS_NEEDED("./AS_NEEDED"))', 'INPUT(AS_NEEDED)']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-script-tokens-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
        assert compiled.returncode == 0, compiled.stderr
        for name in ['AS_NEEDED', 'ordinary.o']:
            (work / name).write_bytes((work / 'entry.o').read_bytes())
        for mode, reference in references.items():
            for route in ['direct', 'include']:
                for spelling in spellings:
                    directive = (f'OUTPUT_ARCH({spelling})' if args.suite == 'arch' else spelling) + '\n'
                    (work / 'included.ld').write_text(directive)
                    layout = 'SECTIONS { .text 0x400000 : { *(.text) } }\n'
                    script = (directive if route != 'include' else 'INCLUDE included.ld\n') + layout
                    (work / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'spelling': spelling,
                           'script': script, 'included_script': directive}
                    for label, linker in [('reference', reference),
                                          ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        output = work / label
                        output.unlink(missing_ok=True)
                        command = [linker, *(['-T'] if route != 'positional' else []),
                                   'layout.ld', *(['entry.o'] if args.suite == 'arch' else []), '-o', output]
                        linked = run(command, work)
                        record = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': output.exists()}
                        if linked.returncode == 0:
                            data = output.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            record['elf'] = dict(zip(['type', 'machine', 'entry'],
                                                     struct.unpack_from('<HH4xQ', data, 16)))
                            record['native_exit'] = run([output], work).returncode
                            assert record['native_exit'] == 7
                        else:
                            assert not output.exists()
                        row[label] = record
                    row['matches'] = ((row['reference']['returncode'] == 0) ==
                                      (row['candidate']['returncode'] == 0) and
                                      all(row['reference'].get(key) == row['candidate'].get(key)
                                          for key in ['elf', 'native_exit', 'output_exists']))
                    rows.append(row)
    report = {'suite': args.suite, 'source': args.build_source, 'assembly': assembly,
              'build': 'cargo build -q -p bald --profile ci-test --no-default-features',
              'compiler_command': ['clang', '-c', 'entry.s', '-o', 'entry.o'],
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'references': {mode: {'path': str(p), 'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                    'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}
                             for mode, p in references.items()},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} discrepancies")


if __name__ == '__main__':
    main()
