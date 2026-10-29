#!/usr/bin/env python3
"""Matched ordinary and affected architecture controls for the remaining41 fixes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
from correctness_completion_support import elf_object
from correctness_elf_support import Elf


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--candidate', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--pairs', type=int, default=15)
    p.add_argument('--oracle-only', action='store_true')
    p.add_argument('--cpu', type=int, default=31)
    p.add_argument('--cases')
    a = p.parse_args()
    assert a.oracle_only or a.pairs == 15, 'hardware qualification requires exactly 15 matched pairs'
    os.sched_setaffinity(0, {a.cpu})
    root = a.out.resolve(); root.mkdir(parents=True, exist_ok=True)
    assert not (root / 'report.json').exists(), 'preserve earlier reports'
    arms = {'baseline': a.baseline.resolve(), 'candidate': a.candidate.resolve()}
    env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
    rng = random.Random(12481278)
    def run(command):
        r = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
        assert r.returncode == 0, (list(map(str, command)), r.stderr.decode(errors='replace'))
        return r
    def obj(name, text, target='x86_64-linux-gnu', flags=()):
        source = root / (name + '.s'); source.write_text(text)
        out = source.with_suffix('.o'); run(['clang', '--target=' + target, *flags, '-c', source, '-o', out]); return out
    exit42 = '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n'
    empty = obj('empty', exit42)
    ordinary = obj('ordinary', exit42 + ''.join(f'.globl f{i}\nf{i}:ret\n' for i in range(1024)))
    gc = obj('gc', exit42 + ''.join(f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}:ret\n' for i in range(2048)))
    notes = '.text\n.globl _start\n_start:' + ''.join(f'call probe{i};' for i in range(64)) + 'lea _.stapsdt.base(%rip),%rsi;mov $60,%eax;mov $42,%edi;syscall\n'
    notes += '.section .stapsdt.base,"aG",@progbits,.stapsdt.base,comdat\n.weak _.stapsdt.base\n_.stapsdt.base:.byte 0\n'
    for i in range(64):
        notes += f'.section .text.probe{i},"ax",@progbits\n.globl probe{i}\nprobe{i}:ret\n.section .note.stapsdt,"",@note\n.balign 4\n.long 8,36,3\n.asciz "stapsdt"\n.balign 4\n.quad probe{i},_.stapsdt.base,0\n.asciz "prov"\n.asciz "probe"\n.byte 0\n.balign 4\n'
    noteobj = obj('notes', notes)
    arm = ''.join(f'.section .text.a{i},"ax",%progbits\n.globl a{i}\n.type a{i},%function\na{i}:\n.fnstart\n.save {{r4,lr}}\npush {{r4,lr}}\nmov r0,#1\npop {{r4,pc}}\n.fnend\n' for i in range(128))
    arm += '.data\n.globl pointers\npointers:' + ','.join([]) + ''.join(f'.word a{i}\n' for i in range(128))
    arm += '.text\n.globl _start\n_start:mov r0,#42;mov r7,#1;svc #0\n.globl __aeabi_unwind_cpp_pr0\n__aeabi_unwind_cpp_pr0:bx lr\n'
    armobj = obj('arm-icf', arm, 'armv7-linux-gnueabihf')
    provider_source = root / 'arm-provider.c'
    provider_source.write_text(''.join(f'int v{i}={i};\n' for i in range(128)))
    provider_object = root / 'arm-provider.o'
    run(['clang', '--target=armv7-linux-gnueabihf', '-fPIC', '-ffreestanding', '-c', provider_source, '-o', provider_object])
    provider = root / 'libarm-provider.so'
    run(['aarch64-linux-gnu-ld', '-m', 'armelf_linux_eabi', '-shared', '-soname', provider.name, provider_object, '-o', provider])
    imports = '.globl _start\n_start:' + ''.join(f'movw r0,:lower16:v{i};movt r0,:upper16:v{i};' for i in range(128))
    imports += 'ldr r0,[r0];cmp r0,#127;mov r0,#43;moveq r0,#42;mov r7,#1;svc #0\n'
    importobj = obj('arm-imports', imports, 'armv7-linux-gnueabihf')
    rv = obj('rv-code', '.globl _start\n_start:li a0,42;li a7,93;ecall\n', 'riscv64-linux-gnu', ['-march=rv64imafdc', '-mabi=lp64d'])
    blobs = [elf_object(root / f'blob{i}.o', [{'name': '.data', 'type': 1, 'flags': 3, 'data': bytes([i]) * 16}], machine=243, flags=5) for i in range(64)]
    groups = obj('groups', exit42 + ''.join(f'.section .text.a{i},"axG",@progbits,sig{i},comdat\n.globl a{i}\na{i}:ret\n.section .text.b{i},"axG",@progbits,sig{i},comdat\n.globl b{i}\nb{i}:ret\n' for i in range(256)))
    merged = obj('merged', exit42 + ''.join(f'.section .text.m{i},"axG",@progbits,sig,comdat\n.globl m{i}\nm{i}:call external;ret\n' for i in range(128)))
    script = root / 'merged.ld'; script.write_text('SECTIONS { .text : { *(.text .text.*) } }\n')
    def gottext():
        return '.globl _start\n_start:' + ''.join(f'movq g{i}@GOTPCREL(%rip),%rax;' for i in range(512)) + 'mov $60,%eax;mov $42,%edi;syscall\n.data\n' + ''.join(f'.globl g{i}\ng{i}:.quad {i}\n' for i in range(512))
    got = obj('got-relax', gottext())
    legacy = obj('got-legacy', gottext(), flags=['-Wa,-mrelax-relocations=no'])
    la = obj('loong', '.globl _start\n_start:' + 'bl target;\n' * 1024 + 'ret\ntarget:ret\n', 'loongarch64-linux-gnu')
    cases = [
        ('empty', [empty], [], 'x86', ['ld', 'ld.lld']),
        ('ordinary', [ordinary], [], 'x86', ['ld', 'ld.lld']),
        ('gc-ordinary', [gc], ['--gc-sections'], 'x86', ['ld', 'ld.lld']),
        ('gc-notes', [noteobj], ['--gc-sections'], 'notes', ['ld', 'ld.lld']),
        ('arm-icf', [armobj], ['--icf=all', '--gc-sections', '-u', 'pointers'], 'arm', ['ld', 'ld.lld']),
        ('arm-imports', [importobj, provider], ['-dynamic-linker', '/lib/ld-linux-armhf.so.3', '-rpath', root], 'arm-imports', ['ld', 'ld.lld']),
        ('riscv-data', [rv, *blobs], [], 'riscv', ['ld', 'ld.lld']),
        ('partial-groups', [groups], ['-r'], 'groups', ['ld', 'ld.lld']),
        ('partial-merged-group', [merged], ['-r', '-T', script], 'merged', ['ld.lld']),
        ('got-relax', [got], [], 'x86', ['ld', 'ld.lld']),
        ('got-legacy', [legacy], [], 'x86', ['ld', 'ld.lld']),
        ('loong-branches', [la], [], 'loong', ['ld', 'ld.lld']),
    ]
    wanted = set(a.cases.split(',')) if a.cases else {x[0] for x in cases}
    def verify(path, kind, arm_name):
        image = Elf(path); symbols = image.symbols(); facts = {'text_size': image.sections['.text'][5]}
        if kind in ['x86', 'notes']:
            assert subprocess.run([path], env=env, timeout=20).returncode == 42
        elif kind == 'riscv':
            assert subprocess.run(['qemu-riscv64-static', path], env=env, timeout=20).returncode == 42
        elif kind == 'arm-imports':
            armroot = Path(env.get('BALD_REMAINING41_ARM_SYSROOT', '/tmp/bald-remaining41-arm-runtime/sysroot/usr/arm-linux-gnueabihf'))
            assert subprocess.run(['qemu-arm-static', '-L', armroot, path], env=env, timeout=20).returncode == 42
            relas = image.section_bytes(image.sections['.rel.dyn'])
            copies = sum(int.from_bytes(relas[at + 4:at + 8], 'little') & 255 == 20 for at in range(0, len(relas), 8))
            assert copies == 128; facts['copy_relocations'] = copies
        elif kind == 'arm':
            assert subprocess.run(['qemu-arm-static', path], env=env, timeout=20).returncode == 42
            header = image.sections['.ARM.exidx']; data = image.section_bytes(header); addresses = []
            for at in range(0, len(data), 8):
                word = int.from_bytes(data[at:at + 4], 'little'); delta = (word & 0x3fffffff) - (word & 0x40000000)
                addresses.append((header[3] + at + delta) & 0xffffffff)
            facts['exidx_entries'] = len(addresses); facts['unique_exidx_addresses'] = len(set(addresses))
            if arm_name == 'candidate': assert addresses == sorted(set(addresses))
        elif kind in ['groups', 'merged']:
            group_rows = []
            for header in image.headers:
                if header[1] == 17:
                    data = image.section_bytes(header); rows = [int.from_bytes(data[i:i + 4], 'little') for i in range(4, len(data), 4)]
                    group_rows.append((len(rows), len(set(rows))))
                    if arm_name == 'candidate' or kind == 'groups': assert len(rows) == len(set(rows))
            assert group_rows; facts['groups'] = len(group_rows); facts['group_members'] = sum(x[0] for x in group_rows)
        elif kind == 'loong':
            code = image.section_bytes(image.sections['.text']); base = image.sections['.text'][3]
            target = symbols['target'][0]
            for i in range(1024):
                word = int.from_bytes(code[i * 4:i * 4 + 4], 'little'); raw = ((word & 0x3ff) << 16) | ((word >> 10) & 0xffff)
                delta = (raw - (1 << 26) if raw & (1 << 25) else raw) * 4
                assert base + i * 4 + delta == target
        return facts
    report = {'counter': None if a.oracle_only else 'instructions:u', 'pairs': 0 if a.oracle_only else a.pairs, 'cpu': a.cpu,
              'phase': 'semantic-smoke' if a.oracle_only else 'performance', 'strict_limit_percent': 1,
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'artifacts': {k: {'path': str(v), 'sha256': hashlib.sha256(v.read_bytes()).hexdigest()} for k, v in arms.items()},
              'inputs': {str(p.name): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.suffix in ['.s', '.o', '.ld', '.c', '.so']},
              'rows': []}
    for case, objects, flags, kind, flavors in cases:
        if case not in wanted: continue
        for flavor in flavors:
            counts = {k: [] for k in arms}; facts = {}; commands = {}
            for pair in range(1 if a.oracle_only else a.pairs):
                order = list(arms); rng.shuffle(order)
                for arm_name in order:
                    alias = root / flavor; alias.unlink(missing_ok=True); alias.symlink_to(arms[arm_name])
                    output = root / (case + '-' + flavor + '-' + arm_name)
                    command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', output]
                    commands[arm_name] = list(map(str, command))
                    if pair == 0 and not a.oracle_only: run(command)
                    log = root / f'{case}-{flavor}-{pair}-{arm_name}.perf'
                    result = run(command if a.oracle_only else ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                    (root / f'{case}-{flavor}-{pair}-{arm_name}.stderr').write_bytes(result.stderr)
                    if not a.oracle_only:
                        counts[arm_name].append(int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1]))
                    facts[arm_name] = verify(output, kind, arm_name)
            baseline, candidate = (statistics.median(counts[k]) for k in ['baseline', 'candidate']) if not a.oracle_only else (None, None)
            change = (candidate / baseline - 1) * 100 if not a.oracle_only else None
            report['rows'].append({'case': case, 'flavor': flavor, 'samples': counts, 'percent_change': change, 'pass': change < 1 if not a.oracle_only else None, 'semantic_pass': True, 'facts': facts, 'commands': commands})
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(case, flavor, change, flush=True)
    report['cells'] = len(report['rows']); report['all_pass'] = all(x['semantic_pass'] if a.oracle_only else x['pass'] for x in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['all_pass'] else 1)


if __name__ == '__main__': main()
