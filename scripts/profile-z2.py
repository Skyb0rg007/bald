#!/usr/bin/env python3
"""Repeat Callgrind instruction counts for the retained bench-z2.py corpus.

Usage: profile-z2.py TIMINGS.json INSTRUCTIONS.json [REPETITIONS=3]
VALGRIND selects the launcher; VALGRIND_LIB supports an extracted installation.
"""
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile

timings, output = map(lambda p: Path(p).resolve(), sys.argv[1:3])
repetitions = int(sys.argv[3]) if len(sys.argv) > 3 else 3
manifest = json.loads(timings.read_text())
root = timings.with_suffix('.corpus')
valgrind = os.environ.get('VALGRIND', 'valgrind')
strip = shutil.which('llvm-strip') or shutil.which('strip')
env = dict(os.environ, BALD_CACHE='0')
results = {'source_timings': str(timings), 'repetitions': repetitions,
           'binaries': {}, 'cases': {}}
rng = random.Random(922)
with tempfile.TemporaryDirectory(prefix='bald-z2-instructions-') as temporary:
    temporary = Path(temporary)
    binaries = {}
    for arm in ('before', 'after'):
        directory = temporary / arm
        directory.mkdir()
        executable = directory / 'bald'
        shutil.copyfile(manifest['binaries'][arm]['path'], executable)
        executable.chmod(0o755)
        assert hashlib.sha256(executable.read_bytes()).hexdigest() == manifest['binaries'][arm]['sha256']
        subprocess.run([strip, '--strip-debug', executable], check=True)
        for mode in ('ld', 'ld.lld'):
            (directory / mode).symlink_to(executable)
        binaries[arm] = directory
        results['binaries'][arm] = {'source_sha256': manifest['binaries'][arm]['sha256'],
                                   'stripped_sha256': hashlib.sha256(executable.read_bytes()).hexdigest()}
    for name, case in manifest['cases'].items():
        counts = {'before': [], 'after': []}
        for _ in range(repetitions):
            order = list(counts)
            rng.shuffle(order)
            for arm in order:
                command = case['commands'][arm].copy()
                command[0] = str(binaries[arm] / Path(command[0]).name)
                command[-1] = str(temporary / 'out')
                profile = temporary / 'callgrind.out'
                run = subprocess.run([valgrind, '--tool=callgrind', '--error-exitcode=99',
                                      '--callgrind-out-file='+str(profile), *command],
                                     cwd=root, env=env, capture_output=True, text=True, timeout=120)
                if run.returncode:
                    raise RuntimeError(name + ': ' + run.stderr)
                count = int(re.search(r'^summary:\s+(\d+)', profile.read_text(), re.M)[1])
                counts[arm].append(count)
        counts['after_over_before'] = statistics.median(counts['after']) / statistics.median(counts['before'])
        results['cases'][name] = counts
        output.write_text(json.dumps(results, indent=2) + '\n')
        print(name, round(counts['after_over_before'], 6), flush=True)
