#!/usr/bin/env python3
"""Compare INPUT_SECTION_FLAGS syntax and frontend flag operands in complete links."""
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


def sections(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
               for i in range(count)]
    sh = headers[strings]
    names = data[sh[4]:sh[4] + sh[5]]
    result = {}
    for h in headers:
        name = names[h[0]:].split(b'\0', 1)[0].decode()
        if name in ('.text', '.custom', '.one', '.two'):
            result[name] = {'size': h[5], 'bytes': data[h[4]:h[4]+h[5]].hex()}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    assembly = ('.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
                '.section .one,"a"\n.byte 17\n.section .two,"aw"\n.byte 34\n')
    cases = {
        'syntax': ['', '& SHF_ALLOC', 'SHF_ALLOC &',
                   'SHF_ALLOC && SHF_WRITE', 'SHF_ALLOC SHF_WRITE'],
        'numeric': ['2', '0x2', '3', '!1', '2 & !1', '0x2 & !0x1'],
        'unknown': ['UNKNOWN', '!UNKNOWN', 'SHF_ALLOC & UNKNOWN', 'SHF_GNU_RETAIN'],
        'control': [None, 'SHF_ALLOC', 'SHF_WRITE', '!SHF_WRITE',
                    'SHF_ALLOC & !SHF_WRITE', 'SHF_ALLOC & SHF_WRITE'],
    }
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-input-flags-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode, reference in references.items():
            for route in ['direct', 'include']:
                for family, flags_list in cases.items():
                    for flags in flags_list:
                        selector = '' if flags is None else f'INPUT_SECTION_FLAGS({flags}) '
                        layout = ('PHDRS { all PT_LOAD FLAGS(7); } '
                                  'SECTIONS { . = 0x400000; .text : { *(.text) } :all '
                                  '.custom : { ' + selector + '*(.one .two) } :all }')
                        (work / 'included.ld').write_text(layout)
                        script = layout if route == 'direct' else f'INCLUDE "{work / "included.ld"}"'
                        (work / 'layout.ld').write_text(script)
                        row = {'mode': mode, 'route': route, 'family': family,
                               'flags': flags, 'script': script, 'included_script': layout}
                        for name, linker in [('reference', reference),
                                             ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            out = work / name
                            out.unlink(missing_ok=True)
                            command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                            linked = run(command)
                            record = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                      'stderr': linked.stderr.decode(errors='replace'), 'output_exists': out.exists()}
                            if linked.returncode == 0:
                                record['sections'] = sections(out.read_bytes())
                                record['native_exit'] = run([out]).returncode
                                assert record['native_exit'] == 7, record
                            else:
                                assert not out.exists(), record
                            row[name] = record
                        row['matches'] = all(row['reference'].get(k) == row['candidate'].get(k)
                                             for k in ['returncode', 'sections', 'native_exit'])
                        rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source,
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'assembly': assembly,
              'references': {mode: {'path': str(p), 'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                    'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for mode, p in references.items()},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")
    for family in cases:
        selected = [r for r in rows if r['family'] == family]
        print(family, len(selected), sum(not r['matches'] for r in selected))


if __name__ == '__main__':
    main()
