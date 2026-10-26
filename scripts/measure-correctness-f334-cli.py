#!/usr/bin/env python3
"""Bounded F334 performance controls with valid baseline and LLD metadata checks."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import statistics
import subprocess
import time
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline-universal', 'baseline-elf', 'candidate-universal', 'candidate-elf']:
        parser.add_argument('--' + name, type=Path, required=name.startswith('baseline'))
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=11)
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    spec = importlib.util.spec_from_file_location('positional', Path(__file__).with_name('test-correctness-positional-augmentation.py'))
    decoder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(decoder)
    reference = Path(reference_lld('ld.lld'))
    env = {**os.environ, 'BALD_CACHE': '0', 'RAYON_NUM_THREADS': '1'}
    report = {'helper_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'reference': {'path': str(reference), 'sha256': hashlib.sha256(reference.read_bytes()).hexdigest()},
              'policy': {'repeats': args.repeats, 'BALD_CACHE': '0', 'RAYON_NUM_THREADS': '1',
                         'candidate_flags': ['--threads=1', '--no-fork'], 'reference_flags': ['--threads=1'],
                         'timing': 'fresh output removed before every run; alternating baseline/candidate order'},
              'tools': {}, 'rows': []}
    for artifact in ['universal', 'elf']:
        paths = {'baseline': getattr(args, 'baseline_' + artifact),
                 'candidate': getattr(args, 'candidate_' + artifact)}
        paths = {label: path.resolve() for label, path in paths.items() if path}
        drivers = {}
        for label, path in paths.items():
            directory = root / 'drivers' / f'{artifact}-{label}'
            directory.mkdir(parents=True, exist_ok=True)
            driver = directory / 'ld.lld'
            driver.unlink(missing_ok=True)
            driver.symlink_to(path)
            drivers[label] = driver
            report['tools'][f'{artifact}-{label}'] = {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        for family in ['scriptless-numeric-1000', 'late-script-samevalue']:
            directory = root / f'{artifact}-{family}'
            directory.mkdir(exist_ok=True)
            if family == 'scriptless-numeric-1000':
                wanted = [f'num_{index:04}' for index in range(1000)]
                pointers = wanted[0] + ',' + wanted[-1]
                flags = [f'--defsym={name}={0x1000 + index}' for index, name in enumerate(wanted)]
                script_text = None
            else:
                wanted = ['chosen', 'alias']
                pointers = ','.join(wanted)
                script_text = 'chosen = 0x1234; alias = chosen;\n'
                script = directory / 'script.ld'
                script.write_text(script_text)
                flags = [script, '--defsym=chosen=0x1234']
            assembly = '.text\n.globl _start\n_start: mov $7,%edi\nmov $60,%eax\nsyscall\n.section .probe,""\n.quad ' + pointers + '\n'
            source = directory / 'input.s'
            source.write_text(assembly)
            obj = directory / 'input.o'
            subprocess.run(['as', source, '-o', obj], check=True, capture_output=True)
            row = {'artifact': artifact, 'family': family, 'assembly': assembly, 'script': script_text,
                   'object_sha256': hashlib.sha256(obj.read_bytes()).hexdigest(),
                   'metadata': {}, 'commands': {}, 'trials': {label: [] for label in paths}}
            def run(label, timed=False):
                output = directory / label
                output.unlink(missing_ok=True)
                command = [reference if label == 'reference' else drivers[label], '--threads=1',
                           *([] if label == 'reference' else ['--no-fork']), *flags, obj, '-o', output]
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                start = time.perf_counter()
                result = subprocess.run(list(map(str, command)), env=env, capture_output=True, timeout=120)
                wall = time.perf_counter() - start
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                assert result.returncode == 0, (command, result.stderr)
                if timed:
                    return {'wall_seconds': wall, 'cpu_seconds': after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime}
                row['commands'][label] = list(map(str, command))
                row['metadata'][label] = decoder.metadata(output, wanted, ['.probe'])
                native = subprocess.run([output], capture_output=True, timeout=10)
                assert native.returncode == 7, (output, native.returncode, native.stderr)
            for label in ['reference', *paths]:
                run(label)
            for label in paths:
                assert row['metadata'][label] == row['metadata']['reference'], (artifact, family, label)
            row['validated_against_lld'] = True
            row['native_exit'] = 7
            for trial in range(args.repeats):
                labels = list(paths)
                if trial % 2:
                    labels.reverse()
                for label in labels:
                    row['trials'][label].append(run(label, timed=True))
            row['medians'] = {label: {field: statistics.median(t[field] for t in trials)
                                      for field in ['wall_seconds', 'cpu_seconds']}
                              for label, trials in row['trials'].items()}
            if 'candidate' in paths:
                row['candidate_over_baseline'] = {field: row['medians']['candidate'][field] / row['medians']['baseline'][field]
                                                   for field in ['wall_seconds', 'cpu_seconds']}
            report['rows'].append(row)
            report['passed'] = len(report['rows']) == 4
            (root / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
            print(artifact, family, json.dumps(row['medians']), flush=True)


if __name__ == '__main__':
    main()
