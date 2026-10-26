#!/usr/bin/env python3
"""Retain full-link OUTPUT_FORMAT/OUTPUT_ARCH differential evidence."""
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


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--suite', choices=['format', 'arch', 'directives'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    if args.suite == 'format':
        cases = [
            ('valid', 'OUTPUT_FORMAT(elf64-x86-64)'),
            ('valid-quoted', 'OUTPUT_FORMAT("elf64-x86-64")'),
            ('valid-triple', 'OUTPUT_FORMAT("elf64-x86-64", "elf64-x86-64", "elf64-x86-64")'),
            ('invalid-prefix', 'OUTPUT_FORMAT(garbage-x86-64)'),
            ('invalid-suffix', 'OUTPUT_FORMAT(elf64-x86-64-garbage)'),
            ('arch-as-format', 'OUTPUT_FORMAT("i386:x86-64")'),
            ('invalid-quoted', 'OUTPUT_FORMAT("typo-x86_64")'),
            ('invalid-control', 'OUTPUT_FORMAT(no_such_format)'),
        ]
    elif args.suite == 'arch':
        cases = [
            ('valid', 'OUTPUT_ARCH(i386:x86-64)'),
            ('valid-quoted', 'OUTPUT_ARCH("i386:x86-64")'),
            ('other-arch', 'OUTPUT_ARCH(i386)'),
            ('unsupported-arch', 'OUTPUT_ARCH(aarch64)'),
            ('unknown-arch', 'OUTPUT_ARCH(nonsense)'),
            ('invalid-prefix', 'OUTPUT_ARCH(garbage-x86-64)'),
            ('invalid-suffix', 'OUTPUT_ARCH(i386:x86-64:garbage)'),
            ('comment-control', 'OUTPUT_ARCH(i386:x86-64 /* ordinary */)'),
            ('block-close-paren', 'OUTPUT_ARCH(i386:x86-64 /* ) */)'),
            ('line-close-paren', 'OUTPUT_ARCH(i386:x86-64 # )\n)'),
            ('block-open-paren-control', 'OUTPUT_ARCH(i386:x86-64 /* ( */)'),
            ('line-open-paren-control', 'OUTPUT_ARCH(i386:x86-64 # (\n)'),
            ('comment-decoy', 'OUTPUT_ARCH(aarch64 /* x86-64 */)'),
        ]
    else:
        cases = [
            ('search-empty', 'SEARCH_DIR()'),
            ('search-space-list', 'SEARCH_DIR("a" "b")'),
            ('search-comma-list', 'SEARCH_DIR("a", "b")'),
            ('search-valid', 'SEARCH_DIR("a")'),
            ('search-empty-name', 'SEARCH_DIR("")'),
            ('extern-empty', 'EXTERN()'),
            ('extern-comma-only', 'EXTERN(,)'),
            ('extern-leading-comma', 'EXTERN(, _start)'),
            ('extern-trailing-comma', 'EXTERN(_start,)'),
            ('extern-valid', 'EXTERN(_start)'),
            ('extern-valid-list', 'EXTERN(_start, _start)'),
            ('absent', ''),
        ]
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-output-targets-') as directory:
        work = Path(directory)
        for alias in ['ld', 'ld.lld']:
            (work / alias).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode, reference in references.items():
            for route in ['direct', 'include']:
                for label, directive in cases:
                    (work / 'included.ld').write_text(directive + '\n')
                    prefix = directive if route == 'direct' else f'INCLUDE "{work / "included.ld"}"'
                    script = prefix + '\nENTRY(_start)\nSECTIONS { . = 0x400000; .text : { *(.text) } }\n'
                    (work / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'case': label,
                           'script': script, 'included_script': directive + '\n'}
                    for role, linker in [('reference', reference),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        output = work / role
                        output.unlink(missing_ok=True)
                        command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', output]
                        linked = run(command)
                        result = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': output.exists()}
                        if linked.returncode == 0:
                            data = output.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            result['elf'] = dict(zip(['type', 'machine', 'entry'],
                                                    [struct.unpack_from('<H', data, 16)[0],
                                                     struct.unpack_from('<H', data, 18)[0],
                                                     struct.unpack_from('<Q', data, 24)[0]]))
                            result['sha256'] = digest(output)
                            result['native_exit'] = run([output]).returncode
                            assert result['native_exit'] == 7, result
                        else:
                            assert not output.exists(), result
                        row[role] = result
                    row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                         for key in ['returncode', 'output_exists', 'elf', 'native_exit'])
                    rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source, 'candidate_sha256': digest(candidate),
              'candidate_build_command': 'cargo build -q -p bald --profile ci-test --no-default-features',
              'suite': args.suite, 'assembly': assembly,
              'references': {name: {'path': str(path), 'sha256': digest(path),
                                    'version': run([path, '--version']).stdout.decode().splitlines()[0]}
                             for name, path in references.items()},
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows),
              'native_executions': sum('native_exit' in row[role] for row in rows
                                       for role in ['reference', 'candidate']), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches, "
          f"{report['native_executions']} native executions")


if __name__ == '__main__':
    main()
