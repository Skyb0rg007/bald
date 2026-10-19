#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Prepare the fixed RISC-V ELF performance corpus; never time compilation.

Generated relocation stress cases complement C/C++ and real glibc links.
All final executables have a zero-exit runtime contract under qemu-user.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shlex
import subprocess

import bench_manifest

CC = 'riscv64-linux-gnu-gcc'
CXX = 'riscv64-linux-gnu-g++'
START = '''.text
.globl _start
_start:
.option push
.option norelax
1: auipc gp, %pcrel_hi(__global_pointer$)
addi gp, gp, %pcrel_lo(1b)
.option pop
call run_test
li a7, 93
ecall
.section .note.GNU-stack,"",@progbits
'''


def run(command):
    return subprocess.run(list(map(str, command)), check=True, capture_output=True, text=True)


def compile_source(directory, name, source, flags=(), compiler=CC):
    src = directory / name
    src.write_text(source)
    obj = src.with_suffix('.o')
    run([compiler, '-c', '-O2', '-march=rv64gc', '-mabi=lp64d', *flags, src, '-o', obj])
    return obj


def driver_arguments(compiler, inputs, flags):
    """Capture GCC's real CRT/library arguments, omitting the unused LTO plugin."""
    output = run([compiler, '-###', *flags, *inputs, '-o', 'unused-output']).stderr
    command = next(shlex.split(line) for line in output.splitlines() if '/collect2 ' in line)
    args = []
    skip = False
    for token in command[1:]:
        if skip:
            skip = False
            continue
        if token in ('-plugin', '-o'):
            skip = True
        elif token.startswith('-plugin-opt='):
            continue
        else:
            args.append(token)
    return args


def prepare(directory):
    directory.mkdir(parents=True, exist_ok=False)
    cases = []

    def add(name, arguments, family, **metadata):
        cases.append(dict(name=name, arguments=list(map(str, arguments)),
                          metadata=dict(family=family, population='generated', **metadata)))

    start = compile_source(directory, 'start.s', START)
    # The endpoints retain small/large relaxation behavior. The former 4,096
    # row used the same two-object indexed path and added no observed failure
    # in the audited campaigns; see benchmark-overlap-audit.md.
    for pairs in (512, 16384):
        lines = ['.text', '.globl run_test', 'run_test:', 'li a0,0']
        for i in range(pairs):
            lines += [f'.Lpair{i}: auipc t0, %pcrel_hi(datum)',
                      f'ld t0, %pcrel_lo(.Lpair{i})(t0)', 'add a0,a0,t0']
        lines += [f'li t1,{42*pairs}', 'sub a0,a0,t1', 'snez a0,a0', 'ret',
                  '.section .sdata,"aw",@progbits', '.balign 8', '.space 64',
                  'datum: .quad 42', '.section .note.GNU-stack,"",@progbits']
        obj = compile_source(directory, f'gp-{pairs}.s', '\n'.join(lines)+'\n')
        args = ['-static', '-e', '_start', start, obj]
        add(f'gp-pairs-{pairs}', args, 'gp-relaxation', pairs=pairs)
        if pairs == 16384:
            add('gp-pairs-no-relax', [*args, '--no-relax'], 'gp-control', pairs=pairs)
            add('gp-pairs-no-relax-gp', [*args, '--no-relax-gp'], 'gp-control', pairs=pairs)

    flags = ['-g', '-ffreestanding', '-fno-pic', '-fno-pie', '-mcmodel=medany',
             '-fno-asynchronous-unwind-tables', '-ffunction-sections', '-fdata-sections']
    cdir = directory/'c';cdir.mkdir()
    def one(i):
        source = 'extern volatile long datum;\n' + '\n'.join(
            f'__attribute__((noinline)) long f_{i}_{j}(void) {{ return datum + {i+j}; }}'
            for j in range(32))
        return compile_source(cdir, f'unit-{i:03}.c', source, flags)
    with ThreadPoolExecutor(max_workers=8) as pool:
        objects = list(pool.map(one, range(256)))
    for count in (64, 256):
        selected = objects[:count]
        archive = directory/f'c-{count}.a';run(['riscv64-linux-gnu-ar', 'rcs', archive, *selected])
        for percent in ((100,) if count == 64 else (1, 25, 100)):
            live = max(1, count*percent//100)
            source = 'volatile long datum __attribute__((section(".sdata"))) = 42;\n'
            source += '\n'.join(f'long f_{i}_0(void);' for i in range(live))
            source += '\nlong run_test(void) { long sum = 0;\n'
            source += '\n'.join(f'sum += f_{i}_0();' for i in range(live))
            source += f'\nreturn sum != {sum(42+i for i in range(live))}; }}\n'
            root = compile_source(directory, f'root-{count}-{percent}.c', source, flags)
            base = ['-static', '-e', '_start', start, root]
            add(f'archive-{count}-{percent}pct', [*base, archive], 'archive', objects=count, extraction_percent=percent)
            if percent == 100:
                add(f'c-{count}-debug', [*base, *selected], 'c', objects=count, debug=True)
                add(f'c-{count}-release', [*base, *selected, '--strip-debug'], 'c', objects=count, debug=False)
                add(f'c-{count}-gc', [*base, *selected, '--gc-sections', '--strip-debug'], 'gc', objects=count)

    program = '''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
__thread long value = 7;
int main(void) {
  char *p = malloc(8192); if (!p) return 1;
  memset(p, 42, 8192); long sum = value;
  for (int i=0;i<8192;i++) sum += p[i];
  free(p); return sum != 344071;
}
'''
    main = compile_source(directory, 'glibc.c', program, ['-g'])
    for mode, link_flags in [('static', ['-static']), ('pie', ['-pie'])]:
        add('glibc-'+mode, driver_arguments(CC, [main], link_flags), 'glibc', libraries='system-glibc', mode=mode)

    cpp = '''#include <algorithm>
#include <numeric>
#include <vector>
#include <stdexcept>
int main() {
  std::vector<int> v(4096); std::iota(v.begin(), v.end(), 0);
  std::reverse(v.begin(), v.end()); std::sort(v.begin(), v.end());
  try { throw std::runtime_error("riscv"); }
  catch (const std::exception &e) { if (e.what()[0] != 'r') return 1; }
  return std::accumulate(v.begin(), v.end(), 0LL) != 8386560;
}
'''
    cppmain = compile_source(directory, 'cpp.cc', cpp, ['-g'], CXX)
    add('cpp-static', driver_arguments(CXX, [cppmain], ['-static']), 'cpp', libraries='system-libstdc++')
    add('cpp-pie', driver_arguments(CXX, [cppmain], ['-pie']), 'cpp', libraries='system-libstdc++')
    manifest = dict(schema='bald.riscv.performance', cases=cases, threads=[1, 8, 16],
                    runtime=['qemu-riscv64-static', '-L', '/usr/riscv64-linux-gnu'],
                    tools={name:run([name,'--version']).stdout.splitlines()[0] for name in (CC,CXX,'riscv64-linux-gnu-ar','qemu-riscv64-static')},
                    generated_files={str(p):bench_manifest.sha256(p) for p in sorted(directory.rglob('*')) if p.is_file()})
    (directory/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    print(f'Prepared {len(cases)} workloads: {directory}/manifest.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    a = parser.parse_args()
    prepare(a.directory.resolve())
