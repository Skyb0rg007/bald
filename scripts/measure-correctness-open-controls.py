#!/usr/bin/env python3
"""Three paired instruction-work diagnostics on valid unchanged ELF inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--valgrind', default='/workspace/tooling/valgrind/usr/bin/valgrind')
    parser.add_argument('--flavor', choices=['gnu', 'lld'], default='gnu')
    parser.add_argument('--cases', help='Comma-separated controls; default: all')
    args = parser.parse_args()
    valgrind_lib = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if valgrind_lib.is_dir():
        os.environ.setdefault('VALGRIND_LIB', str(valgrind_lib))
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    report = {'purpose': 'bounded instruction-work diagnostic; timings are not a latency ranking',
              'binaries': {}, 'cases': [], 'flavor': args.flavor}
    bins = {}
    for arm, path in [('baseline', args.baseline), ('candidate', args.candidate)]:
        bins[arm] = work / arm / ('ld' if args.flavor == 'gnu' else 'ld.lld')
        bins[arm].parent.mkdir()
        bins[arm].symlink_to(path.resolve())
        report['binaries'][arm] = {'path': str(path.resolve()),
                                  'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    assembly = work / 'input.s'
    assembly.write_text('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n' +
                        ''.join(f'.section .data.s{i:04},"aw"\n.byte 7\n' for i in range(1000)))
    obj = work / 'input.o'
    subprocess.run(['clang', '-c', assembly, '-o', obj], check=True)
    helper = work / 'helper.s'
    helper.write_text('.data\n.byte 7\n')
    subprocess.run(['clang', '-c', helper, '-o', work / 'helper.o'], check=True)
    members = []
    for index in range(128):
        member = work / f'member-{index}.o'
        shutil.copyfile(work / 'helper.o', member)
        members.append(member)
    archive = work / 'members.a'
    subprocess.run(['ar', 'crs', archive, *members], check=True)
    scripts = {
        'ordinary': None,
        'archive': None,
        'selectors': 'SECTIONS { .text 0x400000 : { *(.text) } .data 0x500000 : { ' +
                     ' '.join(f'*input.o(.data.s{i:04})' for i in range(1000)) + ' } }',
        'sort': 'SECTIONS { .text 0x400000 : { *(.text) } .data 0x500000 : { *(SORT_BY_NAME(.data.*)) } }',
        'crossrefs': 'NOCROSSREFS(.text .data) SECTIONS { .text 0x400000 : { *(.text) } .data 0x500000 : { *(.data.*) } }',
        'overlay': 'SECTIONS { .text 0x400000 : { *(.text) } OVERLAY 0x500000 : AT(0x600000) { .data { *(.data.*) } } }',
        'aliases': 'SECTIONS { .text 0x400000 : { *(.text) } .data 0x500000 : { ' +
                   ' '.join(f'a{i} = .; b{i} = a{i};' for i in range(1000)) + ' *(.data.*) } }',
    }
    for name, content in scripts.items():
        if args.cases and name not in args.cases.split(','):
            continue
        flags = []
        if name == 'archive':
            flags = ['--whole-archive', str(archive), '--no-whole-archive']
        if content:
            script = work / (name + '.ld')
            script.write_text(content)
            flags = ['-T', str(script)]
        for retained in [False, True]:
            commands, envs = {}, {}
            cell = {'name': name, 'retained': retained, 'instructions': {}, 'milliseconds': {}}
            for arm in bins:
                output = bins[arm].parent / 'out'
                envs[arm] = dict(os.environ, BALD_CACHE=str(output) + '.cache' if retained else 'off')
                commands[arm] = [str(bins[arm]), '--no-fork', '--threads=1',
                                 *(['--incremental'] if retained else []), *flags, str(obj), '-o', str(output)]
                subprocess.run(commands[arm], env=envs[arm], check=True, capture_output=True)
                cell['instructions'][arm], cell['milliseconds'][arm] = [], []
            for pair in range(3):
                for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                    profile = work / f'{name}-{retained}-{pair}-{arm}.callgrind'
                    command = [args.valgrind, '--tool=callgrind', '--quiet',
                               '--callgrind-out-file=' + str(profile), *commands[arm]]
                    subprocess.run(command, env=envs[arm], check=True, capture_output=True, timeout=120)
                    count = int(next(line.split()[1] for line in profile.read_text().splitlines()
                                     if line.startswith('summary:')))
                    cell['instructions'][arm].append(count)
                    start = time.perf_counter_ns()
                    subprocess.run(commands[arm], env=envs[arm], check=True, capture_output=True)
                    cell['milliseconds'][arm].append((time.perf_counter_ns() - start) / 1e6)
            outputs = [bins[arm].parent / 'out' for arm in bins]
            assert outputs[0].read_bytes() == outputs[1].read_bytes(), (name, retained)
            for output in outputs:
                assert subprocess.run([output], timeout=5).returncode == 7
            cell['output_sha256'] = hashlib.sha256(outputs[0].read_bytes()).hexdigest()
            cell['instruction_delta_percent'] = 100 * (statistics.median(cell['instructions']['candidate']) /
                                                       statistics.median(cell['instructions']['baseline']) - 1)
            report['cases'].append(cell)
            (work / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
            print(name, retained, cell['instruction_delta_percent'], flush=True)


if __name__ == '__main__':
    main()
