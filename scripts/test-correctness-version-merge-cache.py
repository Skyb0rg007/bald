#!/usr/bin/env python3
"""Independent VERSION token-cache transfer and mixed-parent merge qualification."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy

BASE = runpy.run_path(str(Path(__file__).with_name('test-correctness-version-byte-repairs.py')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--keep-going', action='store_true')
    args = parser.parse_args()
    gate = BASE['Gate'](args)
    for mode in ['gnu', 'lld']:
        for route in ['standalone-before', 'explicit-before', 'positional-before',
                      'include-all', 'include-after', 'split-after']:
            raw = route in ['include-all', 'include-after', 'split-after']
            second = b'raw\xff' if raw else b'second'
            names = [b'first', second, b'third']
            assembly = b'.text\n.byte 0x90\n'
            for name in names:
                assembly += b'.globl "' + name + b'"\n.type "' + name + b'",@function\n"' + name + b'":mov $7,%eax;ret\n'
            assembly += b'.section .note.GNU-stack,"",@progbits\n'
            work = gate.directory('merge-' + mode + '-' + route, assembly)
            first = b'FIRST { global: first; };'
            for edit, parent in enumerate([b'FIRST', b'MISSING', b'FIRST']):
                second_body = b'SECOND { global: "' + second + b'"; } ' + parent + b';'
                third = b'THIRD { global: third; local: *; } SECOND;'
                (work / 'first.ver').write_bytes(first)
                (work / 'first.ld').write_bytes(b'VERSION {' + first + b'}')
                (work / 'second.ld').write_bytes(b'VERSION {' + second_body + b'}')
                (work / 'third.ld').write_bytes(b'VERSION {' + third + b'}')
                together = b'VERSION {' + second_body + b'} VERSION {' + third + b'}'
                if route == 'standalone-before':
                    flags = ['--version-script', work / 'first.ver', work / 'cached.ld']
                    cached = together
                elif route == 'explicit-before':
                    flags = ['-T', work / 'first.ld', work / 'cached.ld']
                    cached = together
                elif route == 'positional-before':
                    flags = [work / 'first.ld', work / 'cached.ld']
                    cached = together
                elif route == 'include-all':
                    flags = [work / 'cached.ld']
                    cached = b'INCLUDE "' + bytes(work / 'first.ld') + b'"\n' + together
                elif route == 'include-after':
                    flags = ['--version-script', work / 'first.ver', work / 'cached.ld']
                    cached = b'INCLUDE "' + bytes(work / 'second.ld') + b'"\nINCLUDE "' + bytes(work / 'third.ld') + b'"'
                else:
                    flags = ['--version-script', work / 'first.ver', work / 'second.ld', work / 'third.ld']
                    cached = together
                (work / 'cached.ld').write_bytes(cached)
                def inspect(image):
                    metadata = BASE['shared_metadata'](image)
                    assert metadata['functions'] == sorted(name.hex() for name in names), metadata
                    return metadata
                def execute(image):
                    for name, version in zip(names, [b'FIRST', b'SECOND', b'THIRD']):
                        BASE['native_shared'](image, name, version)
                gate.link('VERSION-MERGE', mode, work, edit,
                          ['-shared', '-soname', 'fixture.so', *flags], inspect, execute)
                expected = edit != 1 or mode == 'lld'
                assert (gate.rows[-1]['reference']['status'] == 0) == expected, gate.rows[-1]
    gate.finish()
    report_path = args.out / 'results.json'
    report = json.loads(report_path.read_text())
    report['merge_harness_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    assert report['passed'], report['summary']


if __name__ == '__main__':
    main()
