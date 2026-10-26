#!/usr/bin/env python3
"""Compare Target-name validation and MEMORY field grammar to GNU ld/LLD."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--campaign', choices=['targets', 'memory'], required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    if args.campaign == 'targets':
        cases = {
            'arch_plain': 'OUTPUT_ARCH(i386:x86-64)',
            'arch_quoted': 'OUTPUT_ARCH("i386:x86-64")',
            'arch_unknown_prefix': 'OUTPUT_ARCH(bogus-x86-64)',
            'arch_unknown_suffix': 'OUTPUT_ARCH(i386:x86-64-bogus)',
            'arch_unknown_quoted': 'OUTPUT_ARCH("bogus x86-64")',
            'arch_other_machine': 'OUTPUT_ARCH(arm)',
            'format_plain': 'OUTPUT_FORMAT(elf64-x86-64)',
            'format_quoted': 'OUTPUT_FORMAT("elf64-x86-64")',
            'format_unknown_prefix': 'OUTPUT_FORMAT(bogus-x86-64)',
            'format_unknown_suffix': 'OUTPUT_FORMAT(elf64-x86-64-bogus)',
            'format_unknown_quoted': 'OUTPUT_FORMAT("bogus x86-64")',
        }
        layout = 'SECTIONS { . = 0x400000; .text : { *(.text) } }'
    else:
        cases = {
            'canonical': 'ORIGIN = 0x400000, LENGTH = 4096',
            'abbreviated': 'org = 0x400000, len = 4096',
            'short': 'o = 0x400000, l = 4096',
            'reversed': 'LENGTH = 4096, ORIGIN = 0x400000',
            'duplicate_origin': 'ORIGIN = 1, ORIGIN = 0x400000, LENGTH = 4096',
            'duplicate_length': 'ORIGIN = 0x400000, LENGTH = 4096, LENGTH = 8192',
            'missing_comma': 'ORIGIN = 0x400000 LENGTH = 4096',
            'double_comma': 'ORIGIN = 0x400000,, LENGTH = 4096',
            'leading_comma': ', ORIGIN = 0x400000, LENGTH = 4096',
        }
        cases = {key: 'MEMORY { RAM (rx) : ' + value + ' }' for key, value in cases.items()}
        layout = 'SECTIONS { .text : { *(.text) } > RAM }'
    rows = []
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    with tempfile.TemporaryDirectory(prefix='bald-directive-grammar-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode in ['gnu', 'lld']:
            for route in ['direct', 'include']:
                for label, directive in cases.items():
                    (work / 'included.ld').write_text(directive)
                    script = (directive if route == 'direct' else
                              f'INCLUDE "{work / "included.ld"}"') + '\n' + layout
                    (work / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'case': label,
                           'script': script, 'directive': directive}
                    reference = Path('/usr/bin/ld') if mode == 'gnu' else args.lld.absolute()
                    for name, linker in [('reference', reference),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = work / name
                        out.unlink(missing_ok=True)
                        command = [str(linker), '-T', str(work / 'layout.ld'),
                                   str(work / 'entry.o'), '-o', str(out)]
                        linked = run(command)
                        record = {'command': command, 'returncode': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if linked.returncode == 0:
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            record['elf'] = {'type': struct.unpack_from('<H', data, 16)[0],
                                             'machine': struct.unpack_from('<H', data, 18)[0],
                                             'entry': struct.unpack_from('<Q', data, 24)[0]}
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] == 7, record
                        else:
                            assert not out.exists(), record
                        row[name] = record
                    row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                         for key in ['returncode', 'elf', 'native_exit'])
                    rows.append(row)
    refs = [Path('/usr/bin/ld'), args.lld.absolute()]
    report = {'campaign': args.campaign,
              'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source,
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'assembly': assembly,
              'references': {str(p): {'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                    'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in refs},
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{args.campaign}: {report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
