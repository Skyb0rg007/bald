#!/usr/bin/env python3
"""Paired mixed PAuth performance against equivalent same-address aliases.

The pre-feature binary cannot link same-symbol mixtures. Its input uses hidden
aliases for signed references; the candidate uses the original names. Both
inputs define those aliases and emit identical text, GOT, TLS and relocation
sections and pass the same PAC/TLS runtime checks. IFUNC is excluded because
its distinct-symbol alias canonicalization is a separate correctness concern.
Ordinary identical-input performance must be measured separately.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import struct
import subprocess
from correctness_completion_support import elf

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('output', type=Path)
parser.add_argument('--clang', default='clang')
parser.add_argument('--cpu', type=int, default=30)
parser.add_argument('--samples', type=int, default=15)
parser.add_argument('--targets', type=int, default=256)
args = parser.parse_args()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=True)
environment = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}


def checked(command, cwd=root):
    result = subprocess.run(list(map(str, command)), cwd=cwd, env=environment,
                            capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
    return result


def demand(target, tls=False):
    text = ''
    for signed in [False, True]:
        prefix = ('tlsdesc' if tls else 'got') + ('_auth' if signed else '')
        text += f'adrp x9,:{prefix}:{target}\n'
        if tls:
            text += f'ldr x1,[x9,:{prefix}_lo12:{target}]\nadd x0,x9,:{prefix}_lo12:{target}\n'
        elif signed:
            text += f'add x9,x9,:{prefix}_lo12:{target}\n'
        else:
            text += f'ldr x0,[x9,:{prefix}_lo12:{target}]\n'
    return text


fixture = (Path(__file__).parent / 'fixtures/aarch64-pauth-mixed-runtime.s').read_text()
start, end = fixture.index('.globl p_choose'), fixture.index(' adr x9,__tls_image')
fixture = fixture[:start] + fixture[end:]
start, end = fixture.index('.globl choose'), fixture.index('plain_tls_resolver:')
fixture = fixture[:start] + fixture[end:]
source = fixture
names = ['value', 'target', 'tls', 'cache_auth_only']
for index in range(args.targets):
    data, function, tls = f'data{index}', f'function{index}', f'tls{index}'
    names += [data, function, tls]
    source += '.section .text.bulk,"ax",@progbits\n' + demand(data) + demand(function) + demand(tls, True)
    source += (f'.globl {function}\n.hidden {function}\n.type {function},@function\n'
               f'{function}: mov x0,#42\nret\n'
               f'.data\n.p2align 3\n.globl {data}\n.hidden {data}\n{data}:.quad {index}\n'
               f'.section .tdata,"awT",@progbits\n.p2align 3\n.globl {tls}\n.hidden {tls}\n'
               f'.type {tls},@tls_object\n{tls}:.quad {index}\n')
for name in names:
    source += f'.globl signed_{name}\n.hidden signed_{name}\n.set signed_{name},{name}\n'
# Longest names first so data1 cannot replace the prefix of data10.
alias_source = source
for name in sorted(names, key=len, reverse=True):
    for prefix in ['got_auth', 'got_auth_lo12', 'tlsdesc_auth', 'tlsdesc_auth_lo12']:
        alias_source = alias_source.replace(f':{prefix}:{name}', f':{prefix}:signed_{name}')
script = root / 'runtime.t'
script.write_text('''SECTIONS {
. = 0x400000; .text : { *(.text.start) *(.text*) } .iplt : { *(.iplt) }
.relr.dyn : { __relr_begin = .; *(.relr.dyn) __relr_end = .; }
.relr.auth.dyn : { __auth_relr_begin = .; *(.relr.auth.dyn) __auth_relr_end = .; }
.rela.dyn : { __rela_begin = .; *(.rela.dyn) __rela_end = .; }
.rela.plt : { __plt_begin = .; *(.rela.plt) *(.rela.iplt) __plt_end = .; }
. = ALIGN(4096); .data : { *(.data*) } .got : { *(.got) *(.igot) *(.got.plt) *(.igot.plt) }
.tdata : { __tls_image = .; *(.tdata*) }
}''')
report = {'metric': 'instructions:u', 'cpu': args.cpu, 'samples': args.samples,
          'targets': args.targets, 'comparison': 'equivalent hidden aliases, not identical IR',
          'sha256': {name: hashlib.sha256(binary.read_bytes()).hexdigest() for name, binary in binaries.items()},
          'cases': []}
for arch, triple, emulator in [('le', 'aarch64-linux-gnu', 'qemu-aarch64-static'),
                               ('be', 'aarch64_be-linux-gnu', 'qemu-aarch64_be-static')]:
    objects = {}
    for name, text in [('baseline', alias_source), ('candidate', source)]:
        directory = root / arch / name
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / 'input.s'
        path.write_text(text)
        objects[name] = path.with_suffix('.o')
        checked([args.clang, '-target', triple, '-c', path, '-o', objects[name]])
    for packed in [False, True]:
        output = root / 'image'
        flags = ['-shared', '-Bsymbolic', '-e', '_start', '--no-dynamic-linker', '-T', script]
        if packed:
            flags += ['--pack-dyn-relocs=relr']

        def command(name):
            return [binaries[name], '--no-fork', '--threads=1', *flags, objects[name], '-o', output]

        fingerprints, counts = [], []
        for name in binaries:
            checked(command(name))
            checked([emulator, '-cpu', 'max', output])
            image = elf(output)
            sections = {}
            for section in ['.text', '.got', '.tdata', '.rela.dyn', '.relr.dyn', '.relr.auth.dyn']:
                if section in image['sections']:
                    header, data = image['sections'][section]
                    sections[section] = (header[3], hashlib.sha256(data).hexdigest(), len(data))
            fingerprints.append(sections)
            kinds = Counter()
            for header, data in image['sections'].values():
                if header[1] == 4:
                    kinds.update(info & 0xffffffff for _, info, _ in
                                 struct.iter_unpack(image['endian'] + 'QQq', data))
            for section, kind in [('.relr.dyn', 1027), ('.relr.auth.dyn', 1041)]:
                if section in image['sections']:
                    kinds[kind] += sum((value >> 1).bit_count() if value & 1 else 1
                                       for (value,) in struct.iter_unpack(image['endian'] + 'Q',
                                                                        image['sections'][section][1]))
            counts.append(dict(sorted(kinds.items())))
        assert fingerprints[0] == fingerprints[1], (arch, packed, fingerprints)
        assert counts[0] == counts[1], (arch, packed, counts)
        row = {'arch': arch, 'packed': packed, 'sections': fingerprints[0],
               'relocation_counts': counts[0], 'pairs': []}
        order = random.Random(arch + str(packed))
        for _ in range(args.samples):
            names_order = list(binaries)
            order.shuffle(names_order)
            pair = {}
            for name in names_order:
                counter = root / 'counter'
                checked(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counter,
                         '--', 'taskset', '-c', str(args.cpu), *command(name)])
                pair[name] = sum(int(line.split(',')[0]) for line in counter.read_text().splitlines()
                                 if ',instructions:u,' in line)
            row['pairs'].append(pair)
        row['median_ratio'] = statistics.median(p['candidate'] / p['baseline'] for p in row['pairs'])
        report['cases'].append(row)
        (root / 'performance.json').write_text(json.dumps(report, indent=2) + '\n')
        print(arch, packed, row['median_ratio'], flush=True)
        assert row['median_ratio'] < 1.01, row
