#!/usr/bin/env python3
"""Matched DSO/COMMON/archive controls for the F1186--F1237 ELF repairs."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import struct
import subprocess
import tempfile
from reference_lld import reference_lld
from correctness_elf_support import Elf


def run(command, root, environment):
    result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                            capture_output=True, timeout=120)
    assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
    return result


def verify(image, environment, active):
    result = subprocess.run([str(image)], env=environment, capture_output=True, timeout=20)
    assert result.returncode == 42, (image, result.returncode, result.stderr)
    elf = Elf(image)
    needed = []
    if '.dynamic' in elf.sections:
        strings = elf.section_bytes(elf.sections['.dynstr'])
        needed = [elf.string(strings, value) for tag, value in
                  struct.iter_unpack('<qQ', elf.section_bytes(elf.sections['.dynamic'])) if tag == 1]
    assert needed == (['libcontrol.so'] if active else []), (image, needed, active)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--runs', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=29)
    parser.add_argument('--cases', default='eager,dropped,group,common')
    parser.add_argument('--fixture-dir', type=Path)
    options = parser.parse_args()
    os.sched_setaffinity(0, {options.cpu})
    options.out = options.out.resolve()
    options.out.mkdir(parents=True, exist_ok=True)
    arms = {'baseline': options.baseline.resolve(), 'candidate': options.candidate.resolve()}
    environment = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
    randomizer = random.Random(12041196)
    rows, summary = [], {}
    if options.fixture_dir:
        options.fixture_dir = options.fixture_dir.resolve()
        options.fixture_dir.mkdir(parents=True, exist_ok=True)
    context = contextlib.nullcontext(str(options.fixture_dir)) if options.fixture_dir else tempfile.TemporaryDirectory(prefix='bald-batch50-dso-', dir='/dev/shm')
    commands = {}
    with context as directory:
        root = Path(directory)
        def assemble(name, text):
            source = root / (name + '.s')
            source.write_text(text + '\n.section .note.GNU-stack,"",@progbits\n')
            output = source.with_suffix('.o')
            run(['clang', '-c', source, '-o', output], root, environment)
            return output
        provider = assemble('dso', '.text\n.globl used\n.type used,@function\nused: mov $42,%eax; ret\n' +
            '.data\n' + ''.join(f'.globl dup{i}\n.type dup{i},@object\n.size dup{i},8\ndup{i}: .quad {i}\n' for i in range(256)))
        library = root / 'libcontrol.so'
        run(['ld', '-shared', '-soname', library.name, provider, '-o', library], root, environment)
        duplicates = assemble('duplicates', '.text\n.globl used\nused: ud2\n' +
            '.data\n' + ''.join(f'.globl dup{i}\n.type dup{i},@object\n.size dup{i},8\ndup{i}: .quad {i}\n' for i in range(256)))
        duplicate_archive = root / 'duplicates.a'
        run(['ar', 'rcs', duplicate_archive, duplicates], root, environment)
        archives = {}
        cases = options.cases.split(',')
        for commons in ([False, True] if 'common' in cases else [False]):
            objects = []
            for index in range(256):
                text = f'.text\n.globl f{index}\nf{index}: '
                text += (f'call f{index + 1}; ' if index < 255 else '') + 'ret\n'
                if commons:
                    text += f'.comm c{index},8,8\n'
                objects.append(assemble(f'chain-{commons}-{index}', text))
            archive = root / f'chain-{commons}.a'
            run(['ar', 'rcs', archive, *objects], root, environment)
            archives[commons] = archive
        mains = {}
        for active in [False, True]:
            code = '.text\n.globl _start\n_start: '
            if active:
                code += 'call used@PLT; cmp $42,%eax; jne bad; '
            code += 'call f0; mov $42,%edi; mov $60,%eax; syscall\nbad: ud2\n'
            mains[active] = assemble(f'main-{active}', code)
        for case in cases:
            active = case != 'dropped'
            inputs = [mains[active], '--as-needed', library, archives[case == 'common'], duplicate_archive]
            if case == 'group':
                inputs = ['--start-group', *inputs, '--end-group']
            flags = ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', '-rpath', root]
            for flavor in ['ld', 'ld.lld']:
                key = f'{flavor}-{case}'
                commands[key] = ['--no-fork','--threads=1',*map(str,flags),*map(str,inputs),'-o',str(root/'image')]
                reference = 'ld' if flavor == 'ld' else reference_lld('ld.lld')
                image = root / 'image'
                run([reference, *flags, *inputs, '-o', image], root, environment)
                verify(image, environment, active)
                counts = {arm: [] for arm in arms}
                for pair in range(options.runs):
                    order = list(arms)
                    randomizer.shuffle(order)
                    for arm in order:
                        alias = root / flavor
                        alias.unlink(missing_ok=True)
                        alias.symlink_to(arms[arm])
                        log = options.out / f'{key}-{pair}-{arm}.perf'
                        run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--',
                             alias, '--no-fork', '--threads=1', *flags, *inputs, '-o', image], root, environment)
                        verify(image, environment, active)
                        count = sum(int(line.split(',')[0]) for line in log.read_text().splitlines()
                                    if ',instructions:u,' in line)
                        assert count > 0
                        counts[arm].append(count)
                        rows.append({'case': key, 'pair': pair, 'arm': arm, 'instructions': count})
                baseline, candidate = (statistics.median(counts[arm]) for arm in ['baseline', 'candidate'])
                change = (candidate / baseline - 1) * 100
                summary[key] = {'baseline_median': baseline, 'candidate_median': candidate,
                                'change_percent': change, 'pass': change < 1}
                print(key, summary[key], flush=True)
    report = {'cpu': options.cpu, 'counter': 'instructions:u', 'pairs': options.runs,
              'gate_percent': 1, 'sha256': {arm: hashlib.sha256(path.read_bytes()).hexdigest()
              for arm, path in arms.items()}, 'summary': summary, 'rows': rows}
    (options.out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    (options.out / 'commands.json').write_text(json.dumps(commands, indent=2) + '\n')


if __name__ == '__main__':
    main()
