#!/usr/bin/env python3
"""F927-F930: raw command arguments and linker identity survive -run."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('bald', type=Path)
p.add_argument('--record', action='store_true')
a = p.parse_args()
binary = a.bald.resolve()
records = []


def check(fid, command, predicate, env=None, cwd=None):
    try:
        result = subprocess.run([binary, '-run', *command], capture_output=True, text=True, timeout=3, env=env, cwd=cwd)
        okay = predicate(result)
        observation = dict(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    except subprocess.TimeoutExpired:
        okay = False
        observation = {'timeout': True}
    records.append(dict(id=fid, passed=okay, observation=observation))
    if not a.record:
        assert okay, records[-1]


with tempfile.TemporaryDirectory(prefix='bald-run-round2-') as tmp:
    root = Path(tmp)
    check('F927', ['ld.lld', '--version'], lambda r: r.returncode == 0 and 'LLD' in r.stdout)
    check('F927', ['aarch64-linux-gnu-ld', '--print-output-format'], lambda r: r.returncode == 0 and 'elf64-littleaarch64' in r.stdout)
    check('F927', ['riscv64-linux-gnu-ld', '--print-output-format'], lambda r: r.returncode == 0 and 'elf64-littleriscv' in r.stdout)
    for name in ('runtime space', 'runtime:colon'):
        directory = root / name
        directory.mkdir(mode=0o700)
        env = dict(os.environ, XDG_RUNTIME_DIR=str(directory), TMPDIR=str(directory))
        check('F928', ['sh', '-c', 'ld --version'], lambda r: r.returncode != 0 and '-run:' in r.stderr, env=env)
    if Path('/dev/shm').is_dir() and os.statvfs('/dev/shm').f_flag & os.ST_NOEXEC:
        env = dict(os.environ, XDG_RUNTIME_DIR='/nonexistent/bald-run-directory', TMPDIR='/dev/shm')
        check('F928', ['sh', '-c', 'ld --version'], lambda r: r.returncode != 0 and '-run:' in r.stderr, env=env)
    (root / 'self').write_text('@self')
    os.mkfifo(root / 'fifo')
    for name in ('self', 'fifo'):
        check('F929', ['echo', '@' + name], lambda r, n=name: r.returncode == 0 and r.stdout.strip() == '@' + n, cwd=root)
    check('F930', ['/missing/aarch64-linux-gnu/bin/ld', '--print-output-format'], lambda r: r.returncode == 0 and 'elf64-littleaarch64' in r.stdout)
    check('F930', ['sh', '-c', 'exec /missing/riscv64-linux-gnu/bin/ld --print-output-format'], lambda r: r.returncode == 0 and 'elf64-littleriscv' in r.stdout)
print(json.dumps(records, indent=2))
print(f'{sum(r["passed"] for r in records)}/{len(records)} checks passed')
