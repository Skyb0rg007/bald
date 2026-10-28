#!/usr/bin/env python3
"""Reference differentials for round-2 ELF option and metadata repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def run(argv, cwd, ok=True):
    result = subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True,
                            env={**os.environ, 'BALD_CACHE': '0'}, timeout=30)
    if ok and result.returncode:
        raise AssertionError((argv, result.returncode, result.stderr.decode(errors='replace')))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--lld', type=Path, default=Path('target/reference-lld/f143941ec265f389/ld.lld'))
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    workers = {}
    for label, binary in [('candidate', args.bald), ('baseline', args.baseline)]:
        if binary:
            directory = root / label
            directory.mkdir(exist_ok=True)
            workers[label] = {}
            for mode in ['ld', 'ld.lld']:
                link = directory / mode
                link.unlink(missing_ok=True)
                link.symlink_to(binary.absolute())
                workers[label][mode] = link
    workers['reference'] = {'ld': Path('/usr/bin/ld'), 'ld.lld': args.lld.absolute()}
    rows = []

    def case(issue, name, mode, assembly, flags, inspect=lambda p: True, success=True, files=None, triple=None, patch=None):
        work = root / (issue + '-' + name + '-' + mode)
        work.mkdir(exist_ok=True)
        (work / 'input.s').write_text(assembly)
        run(['llvm-mc', '-filetype=obj', '-triple=' + triple, 'input.s', '-o', 'input.o'] if triple else ['as', 'input.s', '-o', 'input.o'], work)
        if patch:
            patch(work / 'input.o')
        for filename, content in (files or {}).items():
            (work / filename).write_text(content)
        row = {'issue': issue, 'case': name, 'mode': mode}
        for label, links in workers.items():
            output = work / label
            output.unlink(missing_ok=True)
            result = run([links[mode], *flags, 'input.o', '-o', output], work, ok=False)
            valid = (result.returncode == 0) == success
            if result.returncode == 0 and success:
                valid = valid and bool(inspect(output))
            row[label] = {'status': result.returncode, 'passes': valid,
                          'stderr': result.stderr.decode(errors='replace')}
        rows.append(row)
        print(issue, name, mode, {k: v['passes'] for k, v in row.items() if isinstance(v, dict)}, flush=True)

    defined = '.text\n.globl _start,alt,bar\n_start: ret\nalt: nop\nbar: ret\n'
    undefined = '.text\n.globl _start\n_start: call ext\n'
    for mode in ['ld', 'ld.lld']:
        for flags in [['--no-undefined'], ['-z', 'defs'], ['--unresolved-symbols=report-all']]:
            case('F801', flags[-1], mode, undefined, ['-r', *flags],
                 lambda p: ' U ext' in run(['nm', p], root).stdout.decode())
        for first in [[], ['-soname', 'earlier']]:
            for last in [['-soname', ''], ['--soname='], ['-h', '']]:
                expected = 'earlier' if first and mode == 'ld' else None
                def soname(p):
                    lines = [s for s in run(['readelf', '-d', p], root).stdout.decode().splitlines() if '(SONAME)' in s]
                    return lines == [] if expected is None else len(lines) == 1 and '[earlier]' in lines[0]
                case('F803', str(len(rows)), mode, defined, ['-shared', *first, *last], soname)
        case('F800', 'assignment-only', mode, defined, ['-T', 'a.ld', '-T', 'b.ld'],
             lambda p: len({line.split()[0] for line in run(['nm', p], root).stdout.decode().splitlines()
                            if line.split()[-1] in ['zz', 'bar']}) == 1,
             files={'a.ld': 'zz = alt;\n', 'b.ld': 'zz = bar;\n'})
        case('F804', 'fatal-noinhibit', mode, undefined, ['--noinhibit-exec', '--fatal-warnings'], success=mode == 'ld')
    (root / 'dso.s').write_text('.text\n.globl ext\next: ret\n')
    run(['as', root / 'dso.s', '-o', root / 'dso.o'], root)
    run(['/usr/bin/ld', '-shared', root / 'dso.o', '-o', root / 'libext.so'], root)
    for flag in ['-Bstatic', '-dn', '-non_shared', '-static']:
        case('F802', flag, 'ld', undefined, [flag, '-Bdynamic', root / 'libext.so'], success=False)
    case('F802', 'lld-positional', 'ld.lld', undefined, ['-Bstatic', '-Bdynamic', root / 'libext.so'])
    dead = '.globl _start,dead\n.section .text._start,"ax"\n_start: ret\n.section .text.dead,"ax"\ndead: ret\n.section .debug_names,""\n.long dead,dead+5\n'
    case('F797', 'dead-name-index', 'ld.lld', dead, ['--gc-sections'],
         lambda p: 'ffffffff ffffffff' in run(['readelf', '-x', '.debug_names', p], root).stdout.decode())

    for triple in ['x86_64', 'aarch64', 'armv7', 'riscv64', 'powerpc64le', 's390x', 'sparcv9']:
        big = triple in ['s390x', 'sparcv9']
        case('F880', triple, 'ld.lld', '.globl _start\n.text\n_start: nop\n', ['-EL' if big else '-EB'], triple=triple)
    case('F884', 'little-arm-be8', 'ld.lld', '.globl _start\n.text\n_start: nop\n', ['--be8'], triple='armv7')
    def zero_entsize(path):
        data = bytearray(path.read_bytes())
        table = struct.unpack_from('<Q', data, 40)[0]
        size, count = struct.unpack_from('<HH', data, 58)
        for n in range(count):
            offset = table + n * size
            if struct.unpack_from('<Q', data, offset + 8)[0] & 0x30 == 0x30:
                struct.pack_into('<Q', data, offset + 56, 0)
        path.write_bytes(data)
    case('F855', 'zero-string-entsize', 'ld.lld', defined + '.section .rodata.str,"aMS",@progbits,1\n.asciz "hello"\n', [], patch=zero_entsize)
    eh = '.text\n.globl _start,pers\n_start:\n.cfi_startproc\n.cfi_personality 0x08,pers\nnop\nret\n.cfi_endproc\npers: ret\n'
    case('F916', 'signed-personality', 'ld.lld', eh, ['--eh-frame-hdr'])
    case('F797', 'gnu-dead-name-index', 'ld', dead, ['--gc-sections'],
         lambda p: '00000000 00000000' in run(['readelf', '-x', '.debug_names', p], root).stdout.decode())

    report = {'source': run(['git', 'rev-parse', 'HEAD'], Path.cwd()).stdout.decode().strip(),
              'binary_sha256': hashlib.sha256(args.bald.read_bytes()).hexdigest(), 'rows': rows}
    (root / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    failures = [r for r in rows if not r['candidate']['passes'] or not r['reference']['passes']]
    assert not failures, failures


if __name__ == '__main__':
    main()
