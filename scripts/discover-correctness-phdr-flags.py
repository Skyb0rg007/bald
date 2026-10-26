#!/usr/bin/env python3
"""Decode PHDR FLAGS and execute reference/candidate ELF64 images."""
import argparse
import hashlib
import json
import os
import resource
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


def run(command):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=30,
                            env={**os.environ, 'BALD_CACHE': '0'},
                            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0)))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binary = args.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    rows = []
    assembly = ('.global _start, permission\n.set permission, 5\n.text\n'
                '_start: mov $7,%edi; mov $60,%eax; syscall\n')
    expressions = {
        'input-definition': '4 | DEFINED(_start)',
        'absolute-input': 'permission',
        'input-address': '5 | (_start & 0)',
        'missing-symbol': '5 | (missing & 0)',
        'script-definition': '4 | DEFINED(chosen)',
        'script-value': 'chosen',
        'missing-definition': '5 | DEFINED(missing)',
        'literal': '5',
        'octal': '05',
        'sizeof': '5 | (SIZEOF(.text) & 0)',
        'dot': '5 | ((. >> 20) & 2)',
        'address': '5 | ((ADDR(.text) >> 20) & 2)',
        'load-address': '5 | ((LOADADDR(.text) >> 20) & 2)',
    }
    with tempfile.TemporaryDirectory(prefix='bald-phdr-flags-') as directory:
        work = Path(directory)
        for name in ('ld', 'ld.lld'):
            (work / name).symlink_to(binary)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode in refs:
            for address in (0x400000, 0x600000):
                for order in ('before', 'after'):
                    for name, expression in expressions.items():
                        phdrs = f'PHDRS {{ text PT_LOAD FLAGS({expression}); }}'
                        sections = (f'SECTIONS {{ . = {address}; .text : {{ *(.text) }} :text '
                                    'chosen = 5; }')
                        script = ('\n'.join((phdrs, sections)) if order == 'before' else
                                  '\n'.join((sections, phdrs)))
                        (work / 'layout.ld').write_text(script)
                        row = {'mode': mode, 'address': address, 'order': order,
                               'case': name, 'expression': expression, 'script': script}
                        for label, linker in [('reference', refs[mode]),
                                              ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            out = work / label
                            out.unlink(missing_ok=True)
                            command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                            linked = run(command)
                            record = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                      'stderr': linked.stderr.decode(errors='replace'),
                                      'output_exists': out.exists()}
                            if linked.returncode == 0:
                                data = out.read_bytes()
                                assert data[:6] == b'\x7fELF\x02\x01'
                                offset = struct.unpack_from('<Q', data, 32)[0]
                                size, count = struct.unpack_from('<HH', data, 54)
                                headers = [struct.unpack_from('<IIQQQQQQ', data, offset + i * size)
                                           for i in range(count)]
                                loads = [header for header in headers if header[0] == 1]
                                assert len(loads) == 1, headers
                                entry = struct.unpack_from('<Q', data, 24)[0]
                                code_offset = loads[0][2] + entry - loads[0][3]
                                record['entry'] = entry
                                record['entry_bytes'] = data[code_offset:code_offset + 12].hex()
                                assert record['entry_bytes'] == 'bf07000000b83c0000000f05'
                                record['load_flags'] = loads[0][1]
                                record['headers'] = headers
                                record['native_exit'] = run([out]).returncode
                                record['sha256'] = hashlib.sha256(data).hexdigest()
                            else:
                                assert not out.exists()
                            row[label] = record
                        row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                             for key in ('returncode', 'load_flags', 'native_exit'))
                        rows.append(row)
    report = {'source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'build': 'cargo build -q -p bald --profile ci-test --no-default-features',
              'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'assembly': assembly,
              'references': {mode: {'path': str(path), 'version': run([path, '--version']).stdout.decode().strip(),
                                    'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                             for mode, path in refs.items()},
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows), 'rows': rows}
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(report['cases'], 'pairs;', report['mismatches'], 'mismatches')
    for mode in refs:
        for name in expressions:
            mismatches = [row for row in rows if row['mode'] == mode and row['case'] == name and not row['matches']]
            if mismatches:
                row = mismatches[0]
                print(mode, name, len(mismatches),
                      [(key, row['reference'].get(key), row['candidate'].get(key))
                       for key in ('returncode', 'load_flags', 'native_exit')])


if __name__ == '__main__':
    main()
