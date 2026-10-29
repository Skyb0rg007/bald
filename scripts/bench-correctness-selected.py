#!/usr/bin/env python3
"""Matched release instruction controls for the selected correctness repairs."""
from pathlib import Path
import runpy
import sys


def controls(root, run, cases):
    def obj(name, text):
        source = root / (name + '.s')
        source.write_text(text + '\n.section .note.GNU-stack,"",@progbits\n')
        run(['as', source, '-o', name + '.o'])
        return name + '.o'

    provider = obj('group-provider', '.globl anchor\n.type anchor,@function\nanchor:ret\n' +
                   ''.join(f'.globl gs{i}\n.type gs{i},@function\ngs{i}:ret\n' for i in range(256)))
    run(['ld', '-shared', provider, '-o', 'libgroup.so'])
    duplicate = obj('group-member', ''.join(f'.globl gs{i}\n.type gs{i},@function\ngs{i}:ret\n' for i in range(256)))
    run(['ar', 'rcs', 'libgroup.a', duplicate])
    entry = obj('group-entry', '.globl _start\n_start:call anchor@PLT;ret\n')
    for inputs, name in [(['libgroup.so', 'libgroup.a'], 'forward'), (['libgroup.a', 'libgroup.so'], 'backward')]:
        cases['grouped-needed-' + name] = [entry, '--as-needed', '--start-group', *inputs, '--end-group']
    common = obj('common-control', ''.join(f'.comm gs{i},8,8\n' for i in range(128)))
    data = obj('common-data', '.data\n' + ''.join(f'.globl gs{i}\n.type gs{i},@object\n.size gs{i},8\ngs{i}:.quad {i}\n' for i in range(128)))
    run(['ld', '-shared', data, '-o', 'libcommon.so'])
    cases['initialized-common-provider'] = ['m0.o', common, 'libcommon.so']
    cases['emit-relocs-ordinary'] = ['--emit-relocs', 'demand.o', 'libmerge.a']
    cases['gc-no-markers'] = ['--gc-sections', 'demand.o', 'libmerge.a']
    protected = obj('protected-calls', ''.join(
        f'.globl pf{i}\n.protected pf{i}\n.type pf{i},@function\npf{i}:ret\n'
        f'.globl callpf{i}\n.type callpf{i},@function\ncallpf{i}:jmp pf{i}@PLT\n'
        for i in range(256)))
    cases['protected-calls-only'] = ['-shared', protected]
    source = root / 'wasm-base.s'
    source.write_text('.globaltype __memory_base, i32, immutable\n' + ''.join(
        f'.globl wb{i}\n.functype wb{i} () -> (i32)\nwb{i}:\n.functype wb{i} () -> (i32)\n'
        'global.get __memory_base\nend_function\n' for i in range(128)))
    run(['llvm-mc-18', '-triple=wasm32', '-filetype=obj', source, '-o', 'wasm-base.o'])
    cases['wasm-base-references'] = ['-flavor', 'wasm', '--no-entry', '--export-all', 'wasm-base.o']
    if Path(sys.argv[1]).name == 'bald-wasm':
        cases['wasm-base-references'] = cases['wasm-base-references'][2:]


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
