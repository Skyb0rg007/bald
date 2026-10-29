#!/usr/bin/env python3
"""Round seven F1374--F1383: prior controls plus affected cross-target paths."""
from pathlib import Path
import runpy


def cross_controls(root, run, cases):
    fixtures = [
        ('loongarch', 'loongarch64-linux-gnu', '.globl _start\n_start: ret\n.data\n.quad _start\n'),
        ('arm', 'thumbv7a-linux-gnueabihf', '.syntax unified\n.arch armv7-a\n.thumb\n.globl _start\n.thumb_func\n_start: bx lr\n'),
        ('ppc', 'powerpc-linux-gnu', '.globl _start\n_start: blr\n'),
    ]
    for name, target, text in fixtures:
        path = root / (name + '.s'); path.write_text(text)
        run(['clang', '--target=' + target, '-c', path, '-o', name + '.o'])
        # PPC with no GOT demand and ARM typed branches retain identical output.
        # LoongArch GNU base remains unchanged.
        cases[name + '-plain-gnu'] = [name + '.o']
    branches = root / 'loong-dense.s'
    branches.write_text('.globl _start\n_start:\n' + 'bl helper\n' * 1024 + '.section .text.helper,"ax",@progbits\n.globl helper\nhelper: ret\n')
    run(['clang', '--target=loongarch64-linux-gnu', '-c', branches, '-o', 'loong-dense.o'])
    cases['loongarch-defined-branches'] = ['loong-dense.o']
    native = root / 'native-dso.s'
    native.write_text('.globl _start\n_start: ret\n' + ''.join(f'.globl p{i}\n.type p{i},@function\np{i}: ret\n' for i in range(2048)))
    run(['as', native, '-o', 'native-dso.o'])
    cases['gnu-native-dso-nominations'] = ['native-dso.o', 'libprovider.so']
    grouped = root / 'grouped.s'
    grouped.write_text('.option rvc\n.section .text.unlikely,"ax",@progbits\n.globl _start\n_start:\n' + 'call helper\n' * 256 + 'ret\n.globl helper\nhelper: ret\n')
    run(['clang', '--target=riscv64-linux-gnu', '-c', grouped, '-o', 'grouped.o'])
    cases['gnu-riscv-relax-grouped'] = ['grouped.o']
    arm = root / 'arm-dense.s'
    arm.write_text('.syntax unified\n.arch armv7-a\n.thumb\n.globl _start\n.thumb_func\n_start:\n' + 'bl target\n' * 1024 + '.section .text.target,"ax",%progbits\n.globl target\n.thumb_func\ntarget: bx lr\n')
    run(['clang', '--target=thumbv7a-linux-gnueabihf', '-c', arm, '-o', 'arm-dense.o'])
    cases['arm-typed-branches'] = ['arm-dense.o']
    implicit = root / 'search.ld'
    (root / 'libs').mkdir()
    (root / 'libs/libprovider.so').write_bytes((root / 'libprovider.so').read_bytes())
    # Plain -L path control measures implicit-script handling without the repaired marker.
    implicit.write_text('SEARCH_DIR("libs") INPUT(-lprovider)')
    cases['gnu-implicit-search'] = ['caller.o', 'search.ld']


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](cross_controls)
