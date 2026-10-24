#!/usr/bin/env python3
"""Matched production controls for PHDR and ELF symbol-metadata repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from bench_env import cold_link_environment
from bench_stats import balanced_arm_orders, paired_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--rounds', type=int, default=150)
    parser.add_argument('--case', action='append', help='measure only the named cases')
    parser.add_argument('--same-path', action='store_true', help='stage every arm at the same executable path before timing')
    parser.add_argument('--valgrind', type=Path)
    parser.add_argument('--allow-visibility-change', action='store_true')
    parser.add_argument('--allow-alias-size-change', action='store_true')
    args = parser.parse_args()
    report = dict(rounds=args.rounds, same_path=args.same_path, allow_visibility_change=args.allow_visibility_change,
                  allow_alias_size_change=args.allow_alias_size_change, binaries={
        name: dict(path=str(path.resolve()), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        for name, path in [('baseline', args.baseline), ('candidate', args.candidate)]}, cases=[])
    os.sched_setaffinity(0, [min(os.sched_getaffinity(0))])
    env = cold_link_environment()
    with tempfile.TemporaryDirectory(prefix='bald-symbol-families-') as temporary:
        root = Path(temporary)

        def run(command, **kwargs):
            return subprocess.run(list(map(str, command)), cwd=root, env=env,
                                  capture_output=True, check=True, timeout=180, **kwargs)

        def obj(name, source):
            (root / (name + '.s')).write_text(source)
            run(['as', name + '.s', '-o', name + '.o'])
            return root / (name + '.o')

        entry = obj('entry', '.text\n.globl _start,f,g\n.type f,@function\n'
                    '.type g,@function\n_start: mov $60,%eax; mov $23,%edi; syscall\n'
                    'f: ret\ng: ret\n.data\n.globl h\n.hidden h\nh: .quad 1\n')
        donor = obj('donor', ''.join(f'.globl v{i}\n.type v{i},@object\n'
                                     f'.set v{i},{i + 1}\n.size v{i},8\n' for i in range(10000)))
        cases = [('ordinary', [])]
        for name, descriptions in [
            ('phdr-rejected', ''.join(f'.drop{i} : ONLY_IF_RW {{ *(.text) }} :code '
                                     for i in range(256))),
            ('phdr-empty', ''.join(f'.empty{i} : {{ *(.absent) }} :code '
                                  for i in range(256))),
        ]:
            script = root / (name + '.ld')
            script.write_text('PHDRS { code PT_LOAD FLAGS(5); } SECTIONS { . = 0x400000; '
                              + descriptions + '.text : { *(.text) } :code }')
            cases.append((name, ['-T', script]))
        for name, assignments in [
            ('unique-assignments', ''.join(f'a{i} = f;\n' for i in range(2000))),
            ('repeated-assignments', ''.join(f'a{i} = f; a{i} = g; b{i} = a{i};\n'
                                            for i in range(2000))),
            ('hidden-reassignments', ''.join(f'a{i} = h; a{i} = f; b{i} = a{i};\n'
                                            for i in range(2000))),
        ]:
            script = root / (name + '.ld')
            script.write_text(assignments + 'SECTIONS { .text 0x400000 : { *(.text) } }')
            cases.append((name, ['-T', script, *(['-E'] if name == 'hidden-reassignments' else [])]))
        cases.append(('borrowed-symbols', ['--just-symbols=' + str(donor), '-E']))
        cases.append(('borrowed-aliases', ['--just-symbols=' + str(donor), '-E',
                                          *(f'--defsym=a{i}=v{i}' for i in range(2000))]))
        common = obj('common', ''.join(f'.comm common{i},64,64\n' for i in range(1000)))
        provider = obj('provider', '.bss\n' + ''.join(
            f'.balign 64\n.globl common{i}\n.type common{i},@object\n'
            f'common{i}: .zero 64\n.size common{i},64\n' for i in range(1000)))
        library = root / 'provider.so'
        run(['ld', '-shared', provider, '-o', library])
        cases.append(('dynamic-commons', [common, library]))
        tls = obj('tls-symbols', '.section .tdata,"awT",@progbits\n' + ''.join(
            f'.globl tls{i}\n.type tls{i},@tls_object\ntls{i}: .quad {i}\n.size tls{i},8\n'
            for i in range(10000)))
        cases.append(('tls-symbols', ['-E', tls]))
        if args.case:
            cases = [(name, flags) for name, flags in cases if name in args.case]
            assert len(cases) == len(set(args.case)), args.case

        binaries = {}
        for arm, binary in [('base', args.baseline), ('copy', args.baseline), ('cand', args.candidate)]:
            (root / arm).mkdir()
            binaries[arm] = root / arm / 'bald'
            shutil.copy2(binary, binaries[arm])
            run(['strip', '--strip-debug', binaries[arm]])
        output = root / 'out'
        for name, flags in cases:
            def command(arm):
                binary = binaries[arm]
                if args.same_path:
                    binary = root / 'bald'
                    shutil.copyfile(binaries[arm], binary)
                    binary.chmod(0o700)
                return [binary, '--no-fork', '--threads=1', entry, *flags, '-o', output]

            digests = {}
            for arm in binaries:
                run(command(arm))
                status = subprocess.run([output], capture_output=True, timeout=5).returncode
                assert status == 23, (name, arm, status)
                digests[arm] = hashlib.sha256(output.read_bytes()).hexdigest()
            identical = len(set(digests.values())) == 1
            allowed_change = ((name == 'hidden-reassignments' and args.allow_visibility_change)
                              or (name == 'borrowed-aliases' and args.allow_alias_size_change))
            assert identical or allowed_change, (name, digests)
            samples = {arm: [] for arm in binaries}
            for order in balanced_arm_orders(list(binaries), args.rounds, 'families:' + name):
                for arm in order:
                    invocation = command(arm)
                    start = time.perf_counter_ns()
                    run(invocation)
                    samples[arm].append(time.perf_counter_ns() - start)
            row = dict(case=name, samples_ns=samples, output_sha256=digests, output_identical=identical,
                       candidate_over_baseline=paired_ratio(samples['base'], samples['cand']),
                       candidate_over_copy=paired_ratio(samples['copy'], samples['cand']),
                       identical_copy_over_baseline=paired_ratio(samples['base'], samples['copy']))
            if args.valgrind:
                counts = {arm: [] for arm in ['base', 'cand']}
                for order in [('base', 'cand'), ('cand', 'base')]:
                    for arm in order:
                        profile = root / 'callgrind.out'
                        run([args.valgrind, '--tool=callgrind',
                             '--callgrind-out-file=' + str(profile), *command(arm)])
                        counts[arm].append(int(next(line.split()[1] for line in
                                                   profile.read_text().splitlines()
                                                   if line.startswith('summary:'))))
                row['instructions'] = counts
            report['cases'].append(row)
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2) + '\n')
            print(name, row['candidate_over_baseline'], flush=True)


if __name__ == '__main__':
    main()
