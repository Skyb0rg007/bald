#!/usr/bin/env python3
"""Record TARGET validation and STARTUP cardinality in complete ELF links.

Discovery runner: differences are retained rather than asserted as repaired.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import struct
import tempfile
from reference_lld import reference_lld


ASSEMBLY = '.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'


def run(argv, cwd):
    argv = list(map(str, argv))
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE='off'))
    return {'argv': argv, 'status': p.returncode,
            'stdout': p.stdout.decode(errors='replace'),
            'stderr': p.stderr.decode(errors='replace')}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--campaign', choices=['target', 'startup', 'format'], required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    bald = args.bald.resolve()
    reference = reference_lld('ld.lld')
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-directives-') as directory:
        work = Path(directory)
        (work / 'ld').symlink_to(bald)
        (work / 'ld.lld').symlink_to(bald)
        (work / 'entry.s').write_text(ASSEMBLY)
        compile_record = run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
        assert compile_record['status'] == 0, compile_record
        (work / 'start.s').write_text('.data\n.byte 11\n')
        startup_compile = run(['clang', '-c', 'start.s', '-o', 'start.o'], work)
        assert startup_compile['status'] == 0, startup_compile
        if args.campaign == 'target':
            cases = [(v or 'absent', '' if v is None else f'TARGET({v})') for v in
                     [None, 'elf64-x86-64', 'elf_i386', 'elf', 'elfgarbage',
                      'elf64-x86-64-typo', 'default']]
        elif args.campaign == 'format':
            fmt = '"elf64-x86-64"'
            specs = [fmt, ', '.join([fmt] * 3), ', '.join([fmt] * 2),
                     ' '.join([fmt] * 2), fmt + ',', fmt + ',, ' + fmt,
                     ', '.join([fmt] * 4)]
            cases = [(str(i), f'OUTPUT_FORMAT({spec})') for i, spec in enumerate(specs)]
        else:
            cases = [('absent', ''), ('single', 'STARTUP(start.o)'),
                     ('repeat', 'STARTUP(start.o) STARTUP(start.o)'),
                     ('missing-second', 'STARTUP(start.o) STARTUP(missing.o)'),
                     ('include-repeat', 'STARTUP(start.o) INCLUDE nested.ld')]
            (work / 'nested.ld').write_text('STARTUP(start.o)\n')
        for label, script in cases:
            script += '\nSECTIONS { . = 0x400000; .text : { *(.text) } }'
            (work / 'layout.ld').write_text(script + '\n')
            for dialect, ref in [('gnu', '/usr/bin/ld'), ('lld', reference)]:
                for route in ['explicit', 'positional']:
                    row = {'label': label, 'script': script, 'dialect': dialect,
                           'route': route}
                    for name, linker in [('candidate', work / ('ld' if dialect == 'gnu' else 'ld.lld')),
                                         ('reference', ref)]:
                        out = work / 'out'
                        out.unlink(missing_ok=True)
                        inputs = ['entry.o']
                        flags = ['-T', 'layout.ld'] if route == 'explicit' else ['layout.ld']
                        result = run([linker, *flags, *inputs, '-e', '_start', '-o', 'out'], work)
                        result['output_exists'] = out.exists()
                        if result['status'] == 0:
                            assert out.is_file(), result
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01', data[:6]
                            result['elf'] = {'class': data[4], 'endian': data[5],
                                             'machine': struct.unpack_from('<H', data, 18)[0],
                                             'entry': struct.unpack_from('<Q', data, 24)[0]}
                            result['sha256'] = hashlib.sha256(data).hexdigest()
                            try:
                                result['execution'] = run([out], work)
                            except OSError as error:
                                result['execution'] = {'error': str(error)}
                        row[name] = result
                    row['acceptance_mismatch'] = (row['candidate']['status'] == 0) != (row['reference']['status'] == 0)
                    rows.append(row)
    report = {'campaign': args.campaign,
              'source': run(['git', 'rev-parse', 'HEAD'], Path.cwd())['stdout'].strip(),
              'candidate': str(bald), 'candidate_sha256': hashlib.sha256(bald.read_bytes()).hexdigest(),
              'gnu_version': run(['/usr/bin/ld', '--version'], Path.cwd()),
              'lld_version': run([reference, '--version'], Path.cwd()),
              'assembly': ASSEMBLY, 'compile': compile_record,
              'startup_assembly': '.data\n.byte 11\n', 'startup_compile': startup_compile, 'cases': len(rows),
              'mismatches': sum(r['acceptance_mismatch'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs; {report['mismatches']} acceptance mismatches")
    for row in rows:
        if row['acceptance_mismatch']:
            print(row['label'], row['dialect'], row['route'], row['candidate']['status'], row['reference']['status'])


if __name__ == '__main__':
    main()
