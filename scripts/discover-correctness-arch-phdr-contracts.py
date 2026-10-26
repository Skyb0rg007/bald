#!/usr/bin/env python3
"""Bound OUTPUT_ARCH and PHDR FLAGS frontend contracts against native ELF links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv, cwd):
    result = subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True,
                            timeout=60, env={**os.environ, 'BALD_CACHE': '0'})
    return {'command': list(map(str, argv)), 'status': result.returncode,
            'stdout': result.stdout.decode(errors='replace'),
            'stderr': result.stderr.decode(errors='replace')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--family', choices=['arch', 'flags', 'at'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    values = (['i386:x86-64', '"i386:x86-64"', 'i386:x86-64 /* ordinary */',
               'i386:x86-64 /* ) */', 'i386:x86-64 # )\n', 'garbage-x86-64',
               '"garbage-x86-64"', 'i386:x86-64 garbage', 'i386', 'arm', 'garbage']
              if args.family == 'arch' else
              ['5', '7', '5 | (. >> 21)', '5 | (SIZEOF(.text) >> 2)',
               '5 | (DEFINED(_start) << 1)', '5 | (ALIGNOF(.text) >> 1)',
               '5 | chosen', '5 | (1 << 1)'] if args.family == 'flags' else
              ['0x400000', '.', 'ADDR(.text)', '0x400000 + SIZEOF(.text)',
               '0x400000 + (DEFINED(_start) << 12)', 'chosen',
               '0x400000 + (ALIGNOF(.text) << 12)', '0x400000 + (1 << 12)'])
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-arch-phdr-') as directory:
        work = Path(directory)
        drivers = {'gnu': work / 'ld', 'lld': work / 'ld.lld'}
        for driver in drivers.values():
            driver.symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        assert run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)['status'] == 0
        for mode, reference in references.items():
            for route in ['direct', 'include']:
                for value in values:
                    # GNU dot/ADDR AT probes create non-runnable reference images;
                    # this matrix bounds AT findings to runnable images/rejections.
                    if args.family == 'at' and mode == 'gnu' and value in ['.', 'ADDR(.text)']:
                        continue
                    directive = ('OUTPUT_ARCH(' + value + ')' if args.family == 'arch' else
                                 'PHDRS { text PT_LOAD FLAGS(' + value + '); }\nchosen = 2;' if args.family == 'flags' else
                                 'PHDRS { text PT_LOAD AT(' + value + ') FLAGS(5); }\nchosen = 0x500000;')
                    layout = ('SECTIONS { . = 0x400000; .text : { *(.text) }' +
                              (' :text' if args.family != 'arch' else '') + ' }')
                    (work / 'child.ld').write_text(directive)
                    script = (directive if route == 'direct' else 'INCLUDE child.ld') + '\n' + layout
                    (work / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'value': value,
                           'script': script, 'included': directive}
                    for name, linker in [('reference', reference), ('candidate', drivers[mode])]:
                        image = work / name
                        image.unlink(missing_ok=True)
                        record = run([linker, '-T', 'layout.ld', 'entry.o', '-o', image], work)
                        record['published'] = image.exists()
                        if record['status'] == 0:
                            data = image.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            phoff = struct.unpack_from('<Q', data, 32)[0]
                            entsize, count = struct.unpack_from('<HH', data, 54)
                            record['elf'] = {'machine': struct.unpack_from('<H', data, 18)[0],
                                             'entry': struct.unpack_from('<Q', data, 24)[0],
                                             'phdrs': [list(struct.unpack_from('<IIQQQQQQ' if args.family == 'at' else '<II', data, phoff+i*entsize))
                                                       for i in range(count)]}
                            # All selected FLAGS expressions preserve R|X.
                            record['native_exit'] = run([image], work)['status']
                            assert record['native_exit'] == 7, row
                        else:
                            assert not image.exists(), row
                        row[name] = record
                    row['matches'] = ((row['reference']['status'] == 0) ==
                                      (row['candidate']['status'] == 0))
                    if args.family != 'arch' and row['reference']['status'] == row['candidate']['status'] == 0:
                        headers = [row[name]['elf']['phdrs'] for name in ['reference', 'candidate']]
                        if args.family == 'at':
                            headers = [[(h[0], h[1], h[4]) for h in hs] for hs in headers]
                        row['matches'] &= headers[0] == headers[1]
                    rows.append(row)
        report = {'source': args.build_source, 'family': args.family, 'assembly': assembly,
                  'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
                  'references': {mode: {'path': str(path),
                                        'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                                        'version': run([path, '--version'], work)['stdout'].strip()}
                                 for mode, path in references.items()},
                  'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows),
                  'native_executions': sum('native_exit' in row[name] for row in rows
                                           for name in ['reference', 'candidate']), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} discrepancies, "
          f"{report['native_executions']} native executions")


if __name__ == '__main__':
    main()
