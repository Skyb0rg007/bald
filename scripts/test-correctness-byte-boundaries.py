#!/usr/bin/env python3
"""Supplement the version-byte repair gate with byte/label boundary controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy

BASE = runpy.run_path(str(Path(__file__).with_name('test-correctness-version-byte-repairs.py')))
Gate = BASE['Gate']


def labels(gate):
    asm = (b'.text\n.byte 0x90\n.globl plain\n.type plain,@function\nplain: mov $7,%eax; ret\n'
           b'.globl decoy\n.type decoy,@function\ndecoy: mov $11,%eax; ret\n'
           b'.section .note.GNU-stack,"",@progbits\n')
    cases = [('ascii', b'VER_ASCII'), ('ff', b'VER_\xff'), ('c3', b'VER_\xc3'),
             ('unicode', 'VER_é'.encode()), ('replacement', 'VER_\ufffd'.encode()),
             ('dollar-first', b'$FIRST'), ('dollar-single', b'$'),
             ('dollar-middle', b'A$B'), ('dollar-double', b'$$DOUBLE'),
             ('dollar-after-dot', b'A.$B'), ('ascii-underscore', b'A_B'),
             ('ascii-dot', b'A.B')]
    for mode in ['gnu', 'lld']:
        for route in ['standalone', 'direct', 'include', 'positional']:
            for label, name in cases:
                for quoted in [False, True]:
                    directory = gate.directory(f'node-label-{mode}-{route}-{label}-{quoted}', asm)
                    token = b'"' + name + b'"' if quoted else name
                    expected = (token if mode == 'lld' else
                                bytes(byte for byte in name if byte < 128))
                    for edit, (node, identity) in enumerate([(b'BASE', b'BASE'), (token, expected), (b'BASE', b'BASE')]):
                        body = node + b' { global: plain; local: *; };\n'
                        (directory / 'version.ver').write_bytes(body)
                        (directory / 'version.ld').write_bytes(b'VERSION {\n' + body + b'}\n')
                        (directory / 'include.ld').write_bytes(b'INCLUDE "' + os.fsencode(directory / 'version.ld') + b'"\n')
                        flags = {'standalone': ['--version-script', directory / 'version.ver'],
                                 'direct': ['-T', directory / 'version.ld'],
                                 'include': ['-T', directory / 'include.ld'],
                                 'positional': [directory / 'version.ld']}[route]
                        def inspect(path):
                            facts = BASE['shared_metadata'](path)
                            assert facts['functions'] == [b'plain'.hex()], facts
                            assert any(version[0] == identity.hex() for version in facts['versions']), facts
                            return facts
                        gate.link('version-label-boundaries', mode, directory, edit,
                                  ['-shared', '-soname', 'fixture.so', *flags], inspect,
                                  lambda path: BASE['native_shared'](path, b'plain', identity))


def string_boundaries(gate):
    cases = [('slash-nul', b'a\\\0tail', b'a\0'),
             ('escaped-then-source-nul', b'a\\000b\0tail', b'a\0b\0'),
             ('source-nul-before-escape', b'a\0\\377b', b'a\0'),
             ('slash-at-end', b'abc\\', b'abc\0'),
             ('unknown-escape', br'a\xb', b'axb\0'),
             ('octal-boundary', br'\400\477\7777', b" 0'7?77\0"),
             ('newlines', br'a\nb\rc\td', b'a\nb\rc\td\0'),
             ('mixed-raw-escaped', b'\xff\\000\xc3', b'\xff\0\xc3\0')]
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include']:
            for label, operand, expected in cases:
                directory = gate.directory(f'asciz-boundary-{mode}-{route}-{label}', BASE['ENTRY'])
                for edit, (text, emitted) in enumerate([(b'initial', b'initial\0'), (operand, expected), (b'initial', b'initial\0')]):
                    emitted = emitted if mode == 'gnu' else b''
                    asm = (b'.globl _start\n.text\n_start: cmpb $0xa5, blob+' + str(1 + len(emitted)).encode() +
                           b'(%rip)\njne fail\nmov $7,%edi\njmp done\nfail: mov $11,%edi\ndone: mov $60,%eax\nsyscall\n'
                           b'.section .note.GNU-stack,"",@progbits\n')
                    (directory / 'input.s').write_bytes(asm)
                    BASE['checked']([gate.assembler, '-c', directory / 'input.s', '-o', directory / 'input.o'])
                    body = b'blob = .; BYTE(0x5a); ASCIZ "' + text + b'" tail = .; BYTE(0xa5);'
                    (directory / 'body.ld').write_bytes(body)
                    command = body if route == 'direct' else b'INCLUDE "' + os.fsencode(directory / 'body.ld') + b'"'
                    (directory / 'layout.ld').write_bytes(BASE['LAYOUT'] + command + b' } }')
                    def inspect(path):
                        data, names = BASE['sections'](path)[b'.data'], BASE['symbols'](path)
                        assert data == b'\x5a' + emitted + b'\xa5', data
                        assert names[b'tail'] - names[b'blob'] == 1 + len(emitted), names
                        return {'data_hex': data.hex(), 'tail_offset': names[b'tail'] - names[b'blob']}
                    gate.link('ASCIZ-boundaries', mode, directory, edit,
                              ['-T', directory / 'layout.ld'], inspect, BASE['assert_exit'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--family', choices=['labels', 'strings', 'all'], default='all')
    parser.add_argument('--keep-going', action='store_true')
    args = parser.parse_args()
    gate = Gate(args)
    if args.family in ['labels', 'all']:
        labels(gate)
    if args.family in ['strings', 'all']:
        string_boundaries(gate)
    gate.finish()
    path = args.out / 'results.json'
    result = json.loads(path.read_text())
    result['supplemental_harness_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    path.write_text(json.dumps(result, indent=2) + '\n')
    assert result['passed']


if __name__ == '__main__':
    main()
