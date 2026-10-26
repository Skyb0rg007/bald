#!/usr/bin/env python3
"""One bounded late-profile/ordinary attribution pair set, using existing fixtures."""
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import time


def checked(command, env):
    p = subprocess.run(list(map(str, command)), capture_output=True, env=env, timeout=180)
    assert p.returncode == 0, (command, p.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--control', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--fixtures', type=Path, required=True)
    parser.add_argument('--results', type=Path, required=True)
    args = parser.parse_args()
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1')
    rows = []
    for case in ['ordinary', 'late']:
        image = args.fixtures / (case + '.elf')
        def command(arm):
            result = [getattr(args, arm), '-flavor', 'ld.lld', '--no-fork', '--threads=1', args.fixtures / 'input.o', '-o', image]
            if case == 'late':
                result.extend(['--irpgo-profile=' + str(args.fixtures / 'late.txt'), '--bp-startup-sort=function'])
            return result
        expected = {}
        for arm in ['control', 'candidate']:
            image.unlink(missing_ok=True)
            checked(command(arm), env)
            checked([image], env)
            expected[arm] = image.read_bytes()
        assert expected['control'] == expected['candidate'], case
        for pair in range(3):
            row = dict(case=case, pair=pair)
            for arm in (['control', 'candidate'] if pair % 2 == 0 else ['candidate', 'control']):
                image.unlink(missing_ok=True)
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                start = time.perf_counter_ns()
                checked(command(arm), env)
                wall_ns = time.perf_counter_ns() - start
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                row[arm] = dict(wall_ns=wall_ns,
                    user_us=round((after.ru_utime - before.ru_utime) * 1e6),
                    system_us=round((after.ru_stime - before.ru_stime) * 1e6),
                    minor_faults=after.ru_minflt - before.ru_minflt,
                    major_faults=after.ru_majflt - before.ru_majflt,
                    voluntary_ctx=after.ru_nvcsw - before.ru_nvcsw,
                    involuntary_ctx=after.ru_nivcsw - before.ru_nivcsw,
                    command=list(map(str, command(arm))))
                assert image.read_bytes() == expected[arm], (case, arm)
                checked([image], env)
            rows.append(row)
    result = dict(control=str(args.control), candidate=str(args.candidate), fixtures=str(args.fixtures), rounds=rows,
                  note='RUSAGE_CHILDREN deltas bracket only the no-fork linker child; native output checks occur outside them')
    args.results.parent.mkdir(parents=True, exist_ok=True)
    args.results.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
