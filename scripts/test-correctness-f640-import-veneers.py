#!/usr/bin/env python3
"""F640 integration: ARM/AArch64 import veneers call their PLT destination."""
import argparse
import json
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--bald', type=Path, required=True)
parser.add_argument('--out', type=Path, required=True)
args = parser.parse_args()
args.out = args.out.resolve()
args.out.mkdir(parents=True, exist_ok=True)

def run(command, expected=0):
    process = subprocess.run(list(map(str, command)), capture_output=True, timeout=120,
                             env={**os.environ, 'BALD_CACHE': '0'})
    assert process.returncode == expected, (command, process.returncode,
                                             process.stderr.decode(errors='replace'))

cases = [
    ('arm', 'arm-linux-gnueabihf', '/lib/ld-linux-armhf.so.3', 0x10000000,
     'register int number asm("r7")=1; register int value asm("r0")=result;', ['-marm']),
    ('thumb', 'arm-linux-gnueabihf', '/lib/ld-linux-armhf.so.3', 0x10000000,
     'register int number asm("r7")=1; register int value asm("r0")=result;', ['-mthumb']),
    ('aarch64', 'aarch64-linux-gnu', '/lib/ld-linux-aarch64.so.1', 0x20000000,
     'register long number asm("x8")=93; register long value asm("x0")=result;', []),
]
results = []
for arch, triple, interpreter, far, syscall, flags in cases:
    directory = args.out / arch
    directory.mkdir(exist_ok=True)
    (directory / 'library.c').write_text('int imported(void){return 42;}\n')
    (directory / 'main.c').write_text('extern int imported(void); void _start(void){'
        'int result=imported();' + syscall +
        'asm volatile("svc 0"::"r"(number),"r"(value):"memory"); __builtin_unreachable();}\n')
    run([triple + '-gcc-13', '-O2', *flags, '-fPIC', '-shared', '-nostdlib',
         directory / 'library.c', '-o', directory / 'library.so'])
    run([triple + '-gcc-13', '-O2', *flags, '-fno-pic', '-fno-pie', '-c',
         directory / 'main.c', '-o', directory / 'main.o'])
    for name, linker in [('candidate', args.bald.resolve()),
                         ('reference', Path('/usr/bin') / (triple + '-ld'))]:
        linkdir = directory / name
        linkdir.mkdir(exist_ok=True)
        alias = linkdir / 'ld'
        alias.unlink(missing_ok=True)
        alias.symlink_to(linker)
        for placement in ['near', 'far']:
            image = linkdir / placement
            layout = [f'--section-start=.text={far:#x}', '--section-start=.plt=0x10000'] if placement == 'far' else []
            run([alias, '-e', '_start', '-z', 'now', *layout, '-dynamic-linker', interpreter,
                 directory / 'main.o', directory / 'library.so', '-o', image])
            run(['qemu-' + ('arm' if arch == 'thumb' else arch) + '-static',
                 '-L', '/usr/' + triple, image], 42)
            results.append({'architecture': arch, 'placement': placement, 'linker': name})
(args.out / 'report.json').write_text(json.dumps({'passed': results, 'exit': 42}, indent=2) + '\n')
print(json.dumps({'passed': len(results)}))
