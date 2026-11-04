#!/usr/bin/env python3
"""Matched GNU ELF architecture controls: BASELINE CANDIDATE OUTPUT_DIR.

Same optimized profile, one worker and cache disabled. Three alternating
Callgrind pairs per control; strict paired median growth below 1%.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

baseline, candidate = map(lambda p: Path(p).resolve(), sys.argv[1:3])
root = Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1',
           VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
valgrind = '/workspace/tooling/valgrind/usr/bin/valgrind'

def run(args):
    return subprocess.run(list(map(str, args)), cwd=root, env=env, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def assemble(name, target, source):
    src = root / (name + '.s')
    src.write_text(source)
    obj = src.with_suffix('.o')
    run(['clang', '-target', target, '-c', src, '-o', obj])
    return str(obj)

i386 = assemble('tls-i386', 'i386-linux-gnu',
    '.text\n.globl entry\nentry: ret\n.section .tdata,"awT",@progbits\n'
    '.globl value\nvalue: .long 7\n.data\n' + '.long value@gotntpoff\n' * 40000)
arm = assemble('arm', 'armv7-linux-gnueabi',
    '.text\n.globl entry\nentry: bx lr\n.data\n' + '.long entry\n' * 40000)
rv = assemble('riscv', 'riscv32-unknown-elf',
    '.text\n.globl entry\nentry: ret\n.data\n' + '.word entry\n' * 40000)
ppc = assemble('ppc64-notoc', 'powerpc64le-linux-gnu',
    '.abiversion 2\n.text\n.globl toc_func\n.type toc_func,@function\n'
    'toc_func: addis 2,12,.TOC.-toc_func@ha\naddi 2,2,.TOC.-toc_func@l\n'
    '.localentry toc_func,.-toc_func\nli 3,7\nblr\n.size toc_func,.-toc_func\n'
    '.globl notoc_func\n.type notoc_func,@function\nnotoc_func: mflr 0\n'
    'std 0,16(1)\nstdu 1,-32(1)\nstd 2,24(1)\nli 2,0\n'
    'bl toc_func@notoc\nbl random@notoc\nli 3,0\nld 2,24(1)\n'
    'addi 1,1,32\nld 0,16(1)\nmtlr 0\nblr\n.size notoc_func,.-notoc_func\n'
    '.section .note.GNU-stack,"",@progbits\n')
ppc_main = root / 'ppc64-main.c'
ppc_main.write_text('int printf(const char *, ...); int notoc_func(void);\n'
                    'int main(void) { printf("r=%d\\n", notoc_func()); return 0; }\n')
ppc_main_o = ppc_main.with_suffix('.o')
run(['powerpc64le-linux-gnu-gcc', '-O2', '-fPIC', '-c', ppc_main, '-o', ppc_main_o])
assert '.eh_frame' in run(['powerpc64le-linux-gnu-readelf', '-SW', ppc_main_o]).stdout.decode()
provider = assemble('ppc64-provider', 'powerpc64le-linux-gnu',
    '.abiversion 2\n.text\n.globl random\n.type random,@function\nrandom: li 3,7\nblr\n')
provider_so = root / 'ppc64-provider.so'
run(['powerpc64le-linux-gnu-ld', '-shared', provider, '-o', provider_so])
cases = {'i386-ie40000': ['-m', 'elf_i386', '-shared', i386],
         'arm-abs40000': ['-m', 'armelf_linux_eabi', '-e', 'entry', arm],
         'riscv32-abs40000': ['-m', 'elf32lriscv', '-e', 'entry', rv],
         'ppc64-notoc-local-import': ['-m', 'elf64lppc', '-shared', '-Bsymbolic', '--eh-frame-hdr', str(ppc_main_o), ppc, str(provider_so)]}
if selected := env.get('BALD_ARCH_CASES'):
    cases = {name: args for name, args in cases.items() if name in selected.split(',')}
report = {'binaries': {name: {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                      for name, path in [('baseline', baseline), ('candidate', candidate)]},
          'cases': {}, 'limits': 'Targeted parent-process instructions; not universal runtime parity.'}
for name, args in cases.items():
    counts = {'baseline': [], 'candidate': []}
    hashes = {'baseline': [], 'candidate': []}
    for pair in range(3):
        for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
            binary = baseline if arm == 'baseline' else candidate
            output = root / 'image'
            log = root / f'{name}-{pair}-{arm}.cg'
            command = [binary, '--no-fork', '--threads=1', *args, '-o', output]
            run([valgrind, '--tool=callgrind', f'--callgrind-out-file={log}', *command])
            if name == 'ppc64-notoc-local-import':
                symbols = run(['powerpc64le-linux-gnu-readelf', '-sW', output]).stdout.decode()
                assert 'long_branch.toc_func' in symbols and 'plt_call.random.notoc' in symbols
            count = int(re.search(r'^summary: (\d+)', log.read_text(), re.M)[1])
            assert count > 0
            counts[arm].append(count)
            hashes[arm].append(hashlib.sha256(output.read_bytes()).hexdigest())
    change = statistics.median((b / a - 1) * 100
                               for a, b in zip(counts['baseline'], counts['candidate']))
    report['cases'][name] = {'args': args, 'instructions': counts,
                            'paired_median_percent': change, 'strict_under_1_percent': change < 1,
                            'outputs_equal': len(set(hashes['baseline'] + hashes['candidate'])) == 1,
                            'output_sha256': hashes}
    print(name, change, flush=True)
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
if not all(case['strict_under_1_percent'] for case in report['cases'].values()):
    raise SystemExit('architecture performance exceeded the strict 1% limit')
