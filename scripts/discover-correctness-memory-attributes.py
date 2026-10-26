#!/usr/bin/env python3
"""Compare frontend MEMORY attribute selection and acceptance on full ELF links."""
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


def section(data, wanted):
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names_index = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size)
               for i in range(count)]
    names = headers[names_index]
    strings = data[names[4]:names[4] + names[5]]
    for h in headers:
        name = strings[h[0]:].split(b'\0', 1)[0]
        if name == wanted.encode():
            return {'type': h[1], 'flags': h[2], 'address': h[3], 'size': h[5],
                    'bytes': None if h[1] == 8 else data[h[4]:h[4] + h[5]].hex()}
    raise AssertionError(wanted)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    rows = []
    entry = ('.globl _start\n.text\n_start: movzbl probe(%rip), %edi\n'
             'cmp ${expected}, %edi; jne bad\nmov $7,%edi; jmp done\n'
             'bad: mov $11,%edi\ndone: mov $60,%eax; syscall\n')
    payloads = {'rodata': '.section .probe,"a"\nprobe: .byte 42\n',
                'data': '.section .probe,"aw"\nprobe: .byte 42\n',
                'code': '.section .probe,"ax"\nprobe: .byte 42\n',
                'bss': '.section .probe,"aw",@nobits\nprobe: .space 1\n'}
    with tempfile.TemporaryDirectory(prefix='bald-memory-attributes-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        for kind, payload in payloads.items():
            assembly = entry.format(expected=0 if kind == 'bss' else 42) + payload
            (work / 'entry.s').write_text(assembly)
            compiled = run(['as', work / 'entry.s', '-o', work / 'entry.o'])
            assert compiled.returncode == 0, compiled.stderr
            for mode, reference in references.items():
                for attr in ['r', 'w', 'x', 'a', 'i', 'l', '!w', '!x', 'r!w',
                             'r!x', 'r!w!x', 'rw', 'R', 'W', 'I', 'L',
                             '"l"', '"i"', 'r w', '"rw"', '!', 'r!!w']:
                    for explicit in [False, True]:
                        script = (f'MEMORY {{ first ({attr}) : ORIGIN = 0x500000, LENGTH = 0x10000\n'
                                  'fallback (a) : ORIGIN = 0x600000, LENGTH = 0x10000 }\n'
                                  'SECTIONS { .text : { *(.text) } > fallback\n'
                                  '.probe : ALIGN(4096) { *(.probe) }' + (' > first' if explicit else '') + ' }\n')
                        (work / 'layout.ld').write_text(script)
                        row = {'mode': mode, 'kind': kind, 'attribute': attr,
                               'explicit': explicit, 'assembly': assembly, 'script': script}
                        for name, linker in [('reference', reference), ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            out = work / name
                            out.unlink(missing_ok=True)
                            command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                            linked = run(command)
                            record = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                      'stderr': linked.stderr.decode(errors='replace'), 'output_exists': out.exists()}
                            if linked.returncode == 0:
                                record['probe'] = section(out.read_bytes(), '.probe')
                                assert record['probe']['size'] == 1
                                assert record['probe']['bytes'] in ['2a', None]
                                record['native_exit'] = run([out]).returncode
                                assert record['native_exit'] == 7, record
                            else:
                                assert not out.exists(), record
                            row[name] = record
                        row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                             for key in ['returncode', 'probe', 'native_exit'])
                        rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source,
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'references': {mode: {'path': str(p), 'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                     'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for mode, p in references.items()},
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
