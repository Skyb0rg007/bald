#!/usr/bin/env python3
"""Balanced shipping-binary controls for synthetic-storage permission repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from bench_stats import balanced_arm_orders, paired_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--rounds', type=int, default=100)
    args = parser.parse_args()
    os.sched_setaffinity(0, [min(os.sched_getaffinity(0))])
    env = dict(os.environ, BALD_CACHE='0')
    report = dict(rounds=args.rounds, binaries={name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in [('base', args.baseline), ('cand', args.candidate)]}, cases=[])
    with tempfile.TemporaryDirectory(prefix='bald-pe-storage-bench-') as d:
        root = Path(d)

        def run(cmd):
            return subprocess.run(list(map(str, cmd)), cwd=root, env=env,
                                  capture_output=True, check=True, timeout=60)

        (root / 'entry.c').write_text('int entry(void){return 42;}')
        (root / 'many.c').write_text(''.join(f'int value{i}={i};\n' for i in range(10000)))
        (root / 'delay.c').write_text('int replacement(void){return 42;} '
            'void *__delayLoadHelper2(void *d, void **p){*p=(void*)&replacement;return *p;} '
            '__declspec(dllimport) int answer(void); int entry(void){return answer();}')
        (root / 'payload.c').write_text('__declspec(dllexport) int answer(void){return 7;}')
        for stem in ['entry', 'many', 'delay', 'payload']:
            run(['clang', '-target', 'x86_64-windows-msvc', '-O1', '-c', stem+'.c', '-o', stem+'.o'])
        binaries = {}
        for arm, source in [('base', args.baseline), ('copy', args.baseline), ('cand', args.candidate)]:
            folder = root / arm
            folder.mkdir()
            binary = folder / 'lld-link'
            shutil.copy2(source, binary)
            run(['strip', '--strip-debug', binary])
            binaries[arm] = binary
        run([binaries['base'], '--no-fork', '--threads=1', '/dll', '/noentry',
             '/nodefaultlib', 'payload.o', '/out:payload.dll', '/implib:payload.lib'])
        for name, flags in [('ordinary', ['entry.o']), ('many-data', ['entry.o', 'many.o']),
                            ('delay-state', ['delay.o', 'payload.lib', '/delayload:payload.dll'])]:
            def command(arm):
                return [binaries[arm], '--no-fork', '--threads=1', '/entry:entry',
                        '/nodefaultlib', '/subsystem:console', '/out:out.exe', *flags]
            digests = {}
            for arm in binaries:
                run(command(arm))
                digests[arm] = hashlib.sha256((root/'out.exe').read_bytes()).hexdigest()
            assert len(set(digests.values())) == 1, (name, digests)
            samples = {arm: [] for arm in binaries}
            for order in balanced_arm_orders(list(binaries), args.rounds, 'pe-storage:'+name):
                for arm in order:
                    start = time.perf_counter_ns()
                    run(command(arm))
                    samples[arm].append(time.perf_counter_ns()-start)
            row = dict(case=name, samples_ns=samples, output_sha256=digests,
                       candidate_over_baseline=paired_ratio(samples['base'], samples['cand']),
                       identical_copy_over_baseline=paired_ratio(samples['base'], samples['copy']))
            report['cases'].append(row)
            print(name, row['candidate_over_baseline'], flush=True)
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
