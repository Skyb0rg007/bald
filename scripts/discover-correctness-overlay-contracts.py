#!/usr/bin/env python3
"""Retain complete-link OVERLAY grammar and synthesized-symbol comparisons."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


BASE = '.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
DATA = '.section .ov1,"a"\n.byte 1,2,3\n.section .ov2,"a"\n.byte 4,5\n'
MEMBERS = '{ .one { *(.ov1) } .two { *(.ov2) } }'


def run(argv, cwd):
    argv = list(map(str, argv))
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE='off'))
    return dict(argv=argv, status=p.returncode,
                stdout=p.stdout.decode(errors='replace'),
                stderr=p.stderr.decode(errors='replace'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def cases(campaign):
    if campaign == 'grammar':
        for name, options, members in [
            ('plain', '', MEMBERS),
            ('at', 'AT(0x600000)', MEMBERS),
            ('nocross', 'NOCROSSREFS', MEMBERS),
            ('nocross-at', 'NOCROSSREFS AT(0x600000)', MEMBERS),
            ('empty', '', '{}'),
            ('empty-at', 'AT(0x600000)', '{}'),
            ('empty-member', '', '{ .one {} }'),
            ('repeat-at', 'AT(0x600000) AT(0x700000)', MEMBERS),
            ('repeat-nocross', 'NOCROSSREFS NOCROSSREFS', MEMBERS),
            ('at-nocross', 'AT(0x600000) NOCROSSREFS', MEMBERS),
            ('subalign', 'SUBALIGN(4)', MEMBERS),
            ('repeat-subalign', 'SUBALIGN(4) SUBALIGN(8)', MEMBERS),
            ('subalign-at', 'SUBALIGN(4) AT(0x600000)', MEMBERS),
            ('member-semicolon', '', '{ ; .one { *(.ov1) } }'),
        ]:
            yield name, BASE + DATA, f'OVERLAY 0x500000 : {options} {members}', ''
    else:
        overlay = f'OVERLAY 0x500000 : AT(0x600000) {MEMBERS}'
        for symbol in ['__load_start_one', '__load_stop_one',
                       '__load_start_two', '__load_stop_two']:
            weak = (f'.globl _start\n.weak {symbol}\n.text\n_start: '
                    f'mov ${symbol},%rax; test %rax,%rax; mov $7,%edi; '
                    'mov $9,%edx; cmovz %edx,%edi; mov $60,%eax; syscall\n')
            yield 'weak-' + symbol, weak + DATA, overlay, ''
            yield 'strong-' + symbol, BASE + DATA, overlay, f'check = {symbol};'
        yield 'unused', BASE + DATA, overlay, ''
        yield 'defined', BASE + DATA, overlay, 'check = DEFINED(__load_start_one);'
        yield 'explicit-definition', BASE + DATA, overlay, '__load_start_one = 0x1234; check = __load_start_one;'


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--campaign', choices=['grammar', 'symbols'], required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    bald = args.bald.resolve()
    root = Path(__file__).resolve().parent.parent
    lld = reference_lld('ld.lld')
    report = dict(campaign=args.campaign, source=run(['git', 'rev-parse', 'HEAD'], root),
                  candidate=dict(path=str(bald), sha256=sha(bald)),
                  gnu=run(['/usr/bin/ld', '--version'], root),
                  lld=run([lld, '--version'], root),
                  reference_sha256=dict(gnu=sha('/usr/bin/ld'), lld=sha(lld)),
                  compiler=run(['clang', '--version'], root), rows=[])
    with tempfile.TemporaryDirectory(prefix='bald-overlay-contracts-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(bald)
        for label, assembly, overlay, suffix in cases(args.campaign):
            (work / 'entry.s').write_text(assembly)
            compiled = run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
            assert compiled['status'] == 0, compiled
            script = ('SECTIONS { . = 0x400000; .text : { *(.text) } '
                      + overlay + ' ' + suffix + ' }\n')
            for route in ['direct', 'include']:
                (work / 'child.ld').write_text(script)
                (work / 'layout.ld').write_text(script if route == 'direct' else 'INCLUDE child.ld\n')
                for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', lld)]:
                    row = dict(label=label, route=route, dialect=dialect,
                               assembly=assembly, script=script, compile=compiled)
                    for side, linker in [('candidate', work / ('ld' if dialect == 'gnu' else 'ld.lld')),
                                         ('reference', reference)]:
                        out = work / 'out'
                        out.unlink(missing_ok=True)
                        result = run([linker, '-T', 'layout.ld', 'entry.o', '-e', '_start', '-o', 'out'], work)
                        result['output_exists'] = out.exists()
                        if result['status'] == 0:
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            entry, phoff = struct.unpack_from('<QQ', data, 24)
                            phsize, phnum = struct.unpack_from('<HH', data, 54)
                            result['entry'] = entry
                            result['program_headers'] = [struct.unpack_from('<IIQQQQQQ', data, phoff + i * phsize)
                                                         for i in range(phnum)]
                            result['sha256'] = sha(out)
                            result['readelf'] = run(['readelf', '-W', '-h', '-l', '-S', '-s', 'out'], work)
                            result['execution'] = run([out], work)
                            assert result['execution']['status'] in [7, 9], result
                        else:
                            assert not out.exists(), result
                        row[side] = result
                    row['acceptance_mismatch'] = ((row['candidate']['status'] == 0)
                                                  != (row['reference']['status'] == 0))
                    row['runtime_mismatch'] = (row['candidate'].get('execution', {}).get('status')
                                               != row['reference'].get('execution', {}).get('status')
                                               if not row['acceptance_mismatch'] else False)
                    report['rows'].append(row)
    report['pairs'] = len(report['rows'])
    for field in ['acceptance_mismatch', 'runtime_mismatch']:
        report[field] = sum(row[field] for row in report['rows'])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print({key: report[key] for key in ['pairs', 'acceptance_mismatch', 'runtime_mismatch']})
    for row in report['rows']:
        if row['acceptance_mismatch'] or row['runtime_mismatch']:
            print(row['label'], row['dialect'], row['route'],
                  row['candidate']['status'], row['reference']['status'],
                  row['candidate'].get('execution', {}).get('status'),
                  row['reference'].get('execution', {}).get('status'))


if __name__ == '__main__':
    main()
