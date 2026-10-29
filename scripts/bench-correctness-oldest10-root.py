#!/usr/bin/env python3
"""Frozen matched work controls for static script GOT and explicit-version aliases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
from bench_env import controlled_environment
from correctness_elf_support import Elf
from reference_lld import reference_lld


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--frontend', choices=['native', 'universal'], required=True)
    p.add_argument('--cpu', type=int, default=27)
    p.add_argument('--pairs', type=int, default=15)
    p.add_argument('--reference-only', action='store_true')
    a = p.parse_args()
    root = a.output.resolve()
    assert not root.exists(), 'retain previous measurements'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {a.cpu})
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
        assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result

    def obj(name, source, target):
        path = root / (name + '.s')
        path.write_text(source + '\n.section .note.GNU-stack,"",%progbits\n')
        out = path.with_suffix('.o')
        run(['clang-18', '--target=' + target, '-c', path, '-o', out])
        return out

    architectures = [
        ('arm', 'armv7a-linux-gnueabihf', 'armelf_linux_eabi', 'aarch64-linux-gnu-ld', 'qemu-arm-static',
         '.syntax unified\n.arm\n.globl _start\n_start:bl get\nmov r7,#1\nsvc #0'),
        ('thumb', 'thumbv7a-linux-gnueabihf', 'armelf_linux_eabi', 'aarch64-linux-gnu-ld', 'qemu-arm-static',
         '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start:bl get\nmov r7,#1\nsvc #0'),
        ('aarch64', 'aarch64-linux-gnu', 'aarch64linux', 'aarch64-linux-gnu-ld', 'qemu-aarch64-static',
         '.globl _start\n_start:bl get\nmov x8,#93\nsvc #0'),
        ('riscv64', 'riscv64-linux-gnu', 'elf64lriscv', 'riscv64-linux-gnu-ld', 'qemu-riscv64-static',
         '.globl _start\n_start:call get\nli a7,93\necall'),
        ('x86_64', 'x86_64-linux-gnu', 'elf_x86_64', '/usr/bin/ld', None,
         '.globl _start\n_start:call get\nmov %eax,%edi\nmov $60,%eax\nsyscall'),
    ]
    cases = []
    script = root / 'assign.ld'
    script.write_text('PROVIDE(pv = pt);\n')
    for arch, target, emulation, reference, runner, entry in architectures:
        c = root / (arch + '.c')
        c.write_text('extern int pv; int pt=21; int get(void){return pv+pt;}')
        data = c.with_suffix('.o')
        run(['clang-18', '--target=' + target, '-fPIC', '-O1', '-ffreestanding', '-c', c, '-o', data])
        start = obj('start-' + arch, entry, target)
        for flavor in ['ld', 'ld.lld']:
            inputs = [start, data, script] if flavor == 'ld' else [start, data]
            flags = ['-m', emulation, '-static', '--no-relax']
            if flavor == 'ld.lld':
                flags += ['--defsym=pv=pt']
            cases.append((arch + '-script-got', flavor, inputs, flags,
                          reference if flavor == 'ld' else reference_lld('ld.lld'), runner))
    for versioned in [False, True]:
        source, refs = '.text\n', '.text\n'
        for i in range(256):
            name = 'impl' + str(i) if versioned else 'foo' + str(i)
            source += f'.globl {name}\n.type {name},@function\n{name}:mov $42,%eax;ret\n'
            if versioned:
                source += f'.symver {name},foo{i}@@V2\n'
            refs += f'.globl use{i}\n.type use{i},@function\nuse{i}:jmp foo{i}@PLT\n'
        definition = obj('versions-' + str(versioned), source, 'x86_64-linux-gnu')
        reference_obj = obj('refs-' + str(versioned), refs, 'x86_64-linux-gnu')
        versions = root / ('versions-' + str(versioned) + '.map')
        versions.write_text('V2 { global: ' + ''.join(f'foo{i};' for i in range(256)) + ' };')
        for flavor in ['ld', 'ld.lld']:
            cases.append(('explicit-version-aliases-256' if versioned else 'ordinary-version-names-256',
                          flavor, [definition, reference_obj], ['-shared', '--fatal-warnings',
                          '--version-script=' + str(versions)], '/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld'), None))
    drivers = {}
    manifests = {}
    for arm in ['baseline', 'candidate']:
        metadata = json.loads(getattr(a, arm + '_manifest').read_text())
        for name, binary in metadata['binaries'].items():
            assert digest(getattr(a, arm).resolve() / name) == binary['sha256']
        manifests[arm] = {'path': str(getattr(a, arm + '_manifest').resolve()), 'sha256': digest(getattr(a, arm + '_manifest')), 'data': metadata}
        folder = root / arm
        folder.mkdir()
        for flavor in ['ld', 'ld.lld']:
            alias = folder / flavor
            alias.symlink_to(getattr(a, arm).resolve() / ('bald-elf' if a.frontend == 'native' else 'bald'))
            drivers[arm, flavor] = alias
    report = {'counter': 'instructions:u', 'cpu': a.cpu, 'pairs': 0 if a.reference_only else a.pairs,
              'phase': 'oracle_only' if a.reference_only else 'performance', 'frontend': a.frontend,
              'manifests': manifests, 'harness_sha256': digest(Path(__file__)), 'rows': []}

    def facts(case, path, runner, validate, flavor):
        image = Elf(path)
        if case.endswith('script-got'):
            got = image.sections['.got']
            geometry = [(segment[1], segment[5], segment[6]) for segment in image.segments if segment[0] == 1]
            if validate:
                if flavor == 'ld':
                    assert got[2] & 1, (case, got)
                assert all(filesz == memsz for permissions, filesz, memsz in geometry if not permissions & 2)
                result = subprocess.run([runner, str(path)] if runner else [str(path)], capture_output=True, timeout=15)
                assert result.returncode == 42, (case, result.returncode, result.stderr)
            return {'writable_got': bool(got[2] & 1), 'load_segments': geometry, 'got_size': got[5]}
        symbols = run(['readelf', '--dyn-syms', '--wide', path]).stdout
        count = len(re.findall(rb'foo\d+@@V2', symbols))
        assert count == 256, (case, count)
        return {'default_version_exports': count}

    for case, flavor, inputs, flags, oracle, runner in cases:
        expected_path = root / 'reference'
        command = [oracle, *flags, *inputs, '-o', expected_path]
        run(command)
        expected = facts(case, expected_path, runner, True, flavor)
        counts = {'baseline': [], 'candidate': []}
        commands, observed = {}, {}
        for pair in range(0 if a.reference_only else a.pairs):
            for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                output = root / (arm + '-output')
                link = [drivers[arm, flavor], '--no-fork', '--threads=1', *flags, *inputs, '-o', output]
                if pair == 0:
                    run(link)
                raw = root / f'{case}-{flavor}-{pair}-{arm}.perf'
                result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', raw, '--', *link])
                (root / f'{case}-{flavor}-{pair}-{arm}.stderr').write_bytes(result.stderr)
                count = int(re.search(r'^(\d+),[^\n]*instructions:u', raw.read_text(), re.M)[1])
                assert count > 0
                counts[arm].append(count)
                commands[arm] = list(map(str, link))
                if pair == 0:
                    observed[arm] = facts(case, output, runner, arm == 'candidate', flavor)
                    if arm == 'candidate' and case.endswith('script-got'):
                        if flavor == 'ld':
                            assert observed[arm]['writable_got'] == expected['writable_got']
                        else:
                            # Static LLD-mode GOTs retain Bald's existing read-only
                            # policy; loader validity and runtime match the oracle.
                            assert observed[arm]['writable_got'] == observed['baseline']['writable_got']
        medians = {arm: statistics.median(values) for arm, values in counts.items()} if not a.reference_only else {}
        change = 100 * (medians['candidate'] / medians['baseline'] - 1) if medians else 0
        passed = 100 * medians['candidate'] < 101 * medians['baseline'] if medians else True
        report['rows'].append({'case': case, 'flavor': flavor, 'samples': counts, 'medians': medians,
                               'percent_change': change, 'pass': passed, 'reference_command': list(map(str, command)),
                               'reference_facts': expected, 'arm_facts': observed, 'commands': commands})
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(case, flavor, change, passed, flush=True)
    assert len(report['rows']) == 14
    report['pass'] = all(row['pass'] for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
