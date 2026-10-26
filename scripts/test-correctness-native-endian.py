#!/usr/bin/env python3
"""Native x86 byte-order options: warnings, publication and retained replay."""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--qemu-i386', type=Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    root = a.out.resolve()
    root.mkdir(parents=True, exist_ok=False)
    for name in ['ld', 'ld.lld']:
        (root / name).symlink_to(a.bald.resolve())
    rows = []
    report = dict(source=a.source, binary_sha256=hashlib.sha256(a.bald.read_bytes()).hexdigest(), rows=rows)
    for bits, mode, flag, policy, partial in itertools.product(
            [32, 64], ['gnu', 'lld'], ['', '-EL', '-EB'],
            ['normal', 'fatal', 'silent', 'fatal-silent'], [False, True]):
        cell = root / f'{bits}-{mode}-{flag or "default"}-{policy}-{int(partial)}'
        cell.mkdir()
        source, obj, script = cell / 's.s', cell / 's.o', cell / 's.ld'
        entry = ('mov $60,%eax; mov $7,%edi; syscall' if bits == 64 else
                 'mov $1,%eax; mov $7,%ebx; int $0x80')
        source.write_text('.text\n.globl _start\n_start: ' + entry +
                          '\n.section .note.GNU-stack,"",@progbits\n')
        subprocess.run(['as', f'--{bits}', source, '-o', obj], check=True, capture_output=True)
        script.write_text('SECTIONS { .text 0x400000 : { *(.text) } }\n')
        flags = (['-m', 'elf_i386'] if bits == 32 else []) + ([flag] if flag else [])
        flags += ['--fatal-warnings'] if policy in ['fatal', 'fatal-silent'] else []
        flags += ['--no-warnings'] if policy in ['silent', 'fatal-silent'] else []
        flags += (['-r'] if partial else []) + ['-T', str(script), str(obj)]
        expected = None
        row = dict(bits=bits, mode=mode, flag=flag, policy=policy, partial=partial, runs=[])
        rows.append(row)
        for arm in ['reference', 'fresh', 'retained', 'null']:
            output = cell / ('reference' if arm == 'reference' else 'candidate' if arm == 'fresh' else 'retained')
            linker = Path('/usr/bin/ld') if mode == 'gnu' else a.lld
            extra = []
            if arm != 'reference':
                linker = root / ('ld' if mode == 'gnu' else 'ld.lld')
                extra = ['--no-fork', '--threads=1'] + (['--incremental'] if arm != 'fresh' else [])
            environment = {**os.environ, 'BALD_CACHE': str(cell / 'cache') if arm in ['retained', 'null'] else 'off'}
            command = [str(linker), *extra, *flags, '-o', str(output)]
            result = subprocess.run(command, env=environment, capture_output=True, timeout=30)
            warning_count = result.stderr.count(b'endianness requirement')
            facts = dict(success=result.returncode == 0, published=output.exists(), warning_count=warning_count)
            if facts['success']:
                data = output.read_bytes()
                facts['identity'] = [data[4], data[5], int.from_bytes(data[16:18], 'little'), int.from_bytes(data[18:20], 'little')]
                executable = output
                if partial:
                    executable = cell / (arm + '-consumer')
                    subprocess.run(['/usr/bin/ld', *(['-m', 'elf_i386'] if bits == 32 else []),
                                    '-T', script, output, '-o', executable], check=True, capture_output=True)
                executor = [str(a.qemu_i386)] if bits == 32 else []
                facts['exit'] = subprocess.run([*executor, str(executable)], capture_output=True, timeout=5).returncode
                assert facts['exit'] == 7, (row, arm, facts)
            if arm == 'reference':
                expected = facts
            row['runs'].append(dict(arm=arm, command=command, status=result.returncode,
                                    stderr=result.stderr.decode(errors='backslashreplace'), facts=facts))
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            assert facts == expected, (row, arm, expected, facts)
    print(f'{len(rows)} native-endian cells passed (fresh/retained/null, ELF32/64 consumers)')


if __name__ == '__main__':
    main()
