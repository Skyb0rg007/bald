#!/usr/bin/env python3
"""Differentially check OUTPUT_ARCH/OUTPUT_FORMAT name validation (no LTO)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.resolve()}
    directives = [
        '', 'OUTPUT_ARCH(i386:x86-64)', 'OUTPUT_ARCH("i386:x86-64")',
        'OUTPUT_ARCH(i386)', 'OUTPUT_ARCH(aarch64)', 'OUTPUT_ARCH(garbage)',
        'OUTPUT_ARCH(garbage-x86-64)', 'OUTPUT_ARCH(i386:x86-64-garbage)',
        'OUTPUT_FORMAT(elf64-x86-64)', 'OUTPUT_FORMAT("elf64-x86-64")',
        'OUTPUT_FORMAT(garbage-x86-64)', 'OUTPUT_FORMAT(elf64-x86-64-garbage)',
        'OUTPUT_FORMAT(garbage)',
    ]
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-output-targets-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode, reference in references.items():
            for route in ['direct', 'include']:
                for directive in directives:
                    (work / 'included.ld').write_text(directive)
                    script = (directive if route == 'direct' else
                              f'INCLUDE "{work / "included.ld"}"')
                    script += '\nSECTIONS { . = 0x400000; .text : { *(.text) } }\n'
                    (work / 'layout.ld').write_text(script)
                    row = dict(mode=mode, route=route, directive=directive, script=script)
                    for name, linker in [('reference', reference),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = work / name
                        out.unlink(missing_ok=True)
                        command = [linker]
                        if name == 'reference' and mode == 'lld':
                            command += ['-flavor', 'gnu']
                        command += ['-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                        linked = run(command)
                        record = dict(command=list(map(str, command)), returncode=linked.returncode,
                                      stderr=linked.stderr.decode(errors='replace'), output_exists=out.exists())
                        if linked.returncode == 0:
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            record['elf'] = dict(type=struct.unpack_from('<H', data, 16)[0],
                                                 machine=struct.unpack_from('<H', data, 18)[0],
                                                 entry=struct.unpack_from('<Q', data, 24)[0])
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] == 7
                        row[name] = record
                    row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                         for key in ['returncode', 'output_exists', 'elf', 'native_exit'])
                    rows.append(row)
    report = dict(recording_source=run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                  candidate_build_source=args.build_source,
                  candidate_sha256=hashlib.sha256(candidate.read_bytes()).hexdigest(),
                  compiler_version=run(['clang', '--version']).stdout.decode().splitlines()[0],
                  assembly=assembly, references={str(p): {
                      'version': run([p, *(['-flavor', 'gnu'] if mode == 'lld' else []),
                                      '--version']).stdout.decode().splitlines()[0],
                      'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for mode, p in references.items()},
                  cases=len(rows), mismatches=sum(not row['matches'] for row in rows), rows=rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
