#!/usr/bin/env python3
"""Retain differential PHDRS FLAGS/AT evaluation evidence (not a repair test)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=30,
                          env={**os.environ, 'BALD_CACHE': '0'})


def identity(path):
    return {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'version': run([path] + (['-flavor', 'gnu'] if path.name == 'rust-lld' else []) +
                           ['--version']).stdout.decode(errors='replace').strip()}


def decode(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    off = struct.unpack_from('<Q', data, 32)[0]
    stride, count = struct.unpack_from('<HH', data, 54)
    keys = ['type', 'flags', 'offset', 'vaddr', 'paddr', 'filesz', 'memsz', 'align']
    headers = [dict(zip(keys, struct.unpack_from('<IIQQQQQQ', data, off + i * stride)))
               for i in range(count)]
    entry = struct.unpack_from('<Q', data, 24)[0]
    load = next(h for h in headers if h['type'] == 1 and h['vaddr'] <= entry < h['vaddr'] + h['filesz'])
    code = load['offset'] + entry - load['vaddr']
    return {'entry': entry, 'headers': headers, 'entry_bytes': data[code:code + 12].hex()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--family', choices=['flags', 'at'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.resolve()}
    expressions = (['.', '. == 0 ? 5 : 4', 'chosen', 'DEFINED(chosen) ? 5 : 4',
                    'ADDR(.text)', 'SIZEOF(.text)', 'ALIGNOF(.text)',
                    '5', '4', '1 ? 5 : missing'] if args.family == 'flags' else
                   ['.', 'ADDR(.text)', 'LOADADDR(.text)', 'SIZEOF(.text)',
                    'ALIGNOF(.text)', 'SIZEOF_HEADERS', 'chosen', '0', '12', '1 ? 12 : missing'])
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-phdr-options-') as directory:
        work = Path(directory)
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode in refs:
            for vma in [0x400000, 0x600000]:
                for order in ['before', 'after']:
                    for expression in expressions:
                        phdrs = ('PHDRS { text PT_LOAD FLAGS(' + expression + '); }' if args.family == 'flags' else
                                 'PHDRS { text PT_LOAD FLAGS(5); aux PT_NULL AT(' + expression + '); }')
                        layout = ('SECTIONS { . = ' + hex(vma) + '; .text : { *(.text) } :text' +
                                  (' :aux' if args.family == 'at' else '') + ' }')
                        script = 'chosen = 5;\n' + '\n'.join([phdrs, layout] if order == 'before' else [layout, phdrs])
                        (work / 'layout.ld').write_text(script)
                        row = {'mode': mode, 'vma': vma, 'order': order,
                               'expression': expression, 'script': script}
                        for name, linker in [('reference', refs[mode]),
                                             ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            out = work / name
                            out.unlink(missing_ok=True)
                            command = [linker] + (['-flavor', 'gnu'] if name == 'reference' and mode == 'lld' else [])
                            command += ['-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                            linked = run(command)
                            record = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                      'stderr': linked.stderr.decode(errors='replace'), 'output_exists': out.exists()}
                            assert linked.returncode >= 0, record
                            if linked.returncode == 0:
                                record['elf'] = decode(out)
                                record['native_exit'] = run([out]).returncode
                                assert record['elf']['entry_bytes'] == 'bf07000000b83c0000000f05'
                                if args.family == 'at':
                                    assert record['native_exit'] == 7, record
                            else:
                                assert not out.exists(), record
                            row[name] = record
                        def result(record):
                            if record['returncode']:
                                return {'accepted': False}
                            header = record['elf']['headers'][0 if args.family == 'flags' else 1]
                            return {'accepted': True, args.family: header['flags' if args.family == 'flags' else 'paddr'],
                                    'entry': record['elf']['entry'], 'native_exit': record['native_exit']}
                        row['matches'] = result(row['reference']) == result(row['candidate'])
                        rows.append(row)
    report = {'family': args.family, 'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'build_source': args.build_source, 'assembly': assembly, 'candidate': identity(candidate),
              'references': {mode: identity(path) for mode, path in refs.items()},
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
