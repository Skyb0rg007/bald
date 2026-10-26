#!/usr/bin/env python3
"""Retain reference comparisons for OUTPUT_ARCH and OUTPUT_FORMAT identities."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ASSEMBLY = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
CASES = {
    'absent': '',
    'arch-valid': 'OUTPUT_ARCH(i386:x86-64)',
    'arch-quoted-valid': 'OUTPUT_ARCH("i386:x86-64")',
    'arch-invalid-prefix': 'OUTPUT_ARCH(fake-x86-64)',
    'arch-invalid-suffix': 'OUTPUT_ARCH(i386:x86-64-junk)',
    'arch-invalid-comma': 'OUTPUT_ARCH(i386:x86-64,garbage)',
    'arch-invalid-plain': 'OUTPUT_ARCH(bogus)',
    'arch-mismatch': 'OUTPUT_ARCH(i386)',
    'arch-replaced': 'OUTPUT_ARCH(i386)\nOUTPUT_ARCH(i386:x86-64)',
    'arch-final-mismatch': 'OUTPUT_ARCH(i386:x86-64)\nOUTPUT_ARCH(i386)',
    'arch-repeated-valid': 'OUTPUT_ARCH(i386:x86-64)\nOUTPUT_ARCH(i386:x86-64)',
    'format-valid': 'OUTPUT_FORMAT(elf64-x86-64)',
    'format-quoted-valid': 'OUTPUT_FORMAT("elf64-x86-64")',
    'format-invalid-prefix': 'OUTPUT_FORMAT(fake-elf64-x86-64)',
    'format-invalid-suffix': 'OUTPUT_FORMAT(elf64-x86-64-junk)',
    'format-invalid-quoted': 'OUTPUT_FORMAT("fake-elf64-x86-64")',
    'format-invalid-plain': 'OUTPUT_FORMAT(bogus)',
    'format-repeated-valid': 'OUTPUT_FORMAT(elf64-x86-64)\nOUTPUT_FORMAT(elf64-x86-64)',
}


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=60,
                          env={**os.environ, 'BALD_CACHE': '0'})


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--gnu', type=Path, default=Path('/usr/bin/ld'))
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': args.gnu.absolute(), 'lld': args.lld.absolute()}
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-output-targets-') as directory:
        work = Path(directory)
        (work / 'entry.s').write_text(ASSEMBLY)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode, reference in references.items():
            linker = work / ('ld' if mode == 'gnu' else 'ld.lld')
            linker.symlink_to(candidate)
            for route in ['direct', 'include']:
                for case, directive in CASES.items():
                    (work / 'inner.ld').write_text(directive + '\n')
                    layout = 'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
                    script = (directive if route == 'direct' else
                              f'INCLUDE "{work / "inner.ld"}"') + '\n' + layout
                    (work / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'case': case,
                           'directive': directive, 'script': script}
                    for name, executable in [('reference', reference), ('candidate', linker)]:
                        out = work / 'out'
                        out.unlink(missing_ok=True)
                        command = [executable, '-T', work / 'layout.ld',
                                   work / 'entry.o', '-o', out]
                        result = run(command)
                        record = {'command': list(map(str, command)),
                                  'returncode': result.returncode,
                                  'stderr': result.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if result.returncode == 0:
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            record['elf'] = {'class': data[4], 'endian': data[5],
                                             'type': struct.unpack_from('<H', data, 16)[0],
                                             'machine': struct.unpack_from('<H', data, 18)[0],
                                             'entry': struct.unpack_from('<Q', data, 24)[0]}
                            record['sha256'] = digest(out)
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] == 7
                        else:
                            assert not out.exists(), record
                        row[name] = record
                    row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                         for key in ['returncode', 'elf', 'native_exit'])
                    rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source, 'candidate_sha256': digest(candidate),
              'build': 'cargo build -p bald --profile ci-test --no-default-features',
              'assembly': ASSEMBLY,
              'references': {mode: {'path': str(path), 'sha256': digest(path),
                                   'version': run([path, '--version']).stdout.decode().splitlines()[0]}
                             for mode, path in references.items()},
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows),
              'native_executions': sum('native_exit' in row[name] for row in rows
                                       for name in ['reference', 'candidate']), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} discrepancies, "
          f"{report['native_executions']} native executions")
    for mode in references:
        print(mode, sorted({r['case'] for r in rows if r['mode'] == mode and not r['matches']}))


if __name__ == '__main__':
    main()
