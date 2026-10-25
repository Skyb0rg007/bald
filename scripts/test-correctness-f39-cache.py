#!/usr/bin/env python3
"""F39 shard schema migration, optionally seeded by the pre-repair binary."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

candidate = Path(sys.argv[1]).resolve()
baseline = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
baseline_expected = int(sys.argv[3]) if len(sys.argv) > 3 else 0
with tempfile.TemporaryDirectory(prefix='bald-f39-cache-') as directory:
    root = Path(directory)
    environment = dict(os.environ, BALD_CACHE=str(root / 'cache'), BALD_RELINK_CACHE='off')

    def run(args):
        return subprocess.run(list(map(str, args)), cwd=root, env=environment,
                              capture_output=True, timeout=60)

    sources = {
        'entry': '.text\n.globl _start\n_start: mov foo(%rip),%edi; mov $60,%eax; syscall\n',
        'weak': '.data\n.weak foo\n.type foo,@object\nfoo: .long 30\n.size foo,4\n',
        'common': '.comm foo,8,16\n',
        'unique': '.data\n.globl foo\n.type foo,@gnu_unique_object\nfoo: .long 32\n.size foo,4\n',
    }
    for name, source in sources.items():
        (root / f'{name}.s').write_text(source)
        result = run(['as', f'{name}.s', '-o', f'{name}.o'])
        assert result.returncode == 0, result.stderr
    for label, binary in [('candidate', candidate), ('baseline', baseline)]:
        if binary:
            (root / label).mkdir()
            (root / label / 'ld.lld').symlink_to(binary)
    versions = [('candidate', 32)] * 2
    if baseline:
        versions = [('baseline', baseline_expected)] + versions + [('baseline', baseline_expected), ('candidate', 32)]
    for label, expected in versions:
        for workers in [1, 4]:
            result = run([root / label / 'ld.lld', '--no-fork', '--stats', f'--threads={workers}',
                          'entry.o', 'weak.o', 'common.o', 'unique.o', '-o', 'image'])
            assert result.returncode == 0, result.stderr
            assert run([root / 'image']).returncode == expected, (label, workers)
            print(label, workers, 'exit', expected, result.stderr.decode(errors='replace'), flush=True)
    print('Persistent cold/warm/migrated resolution preserves the current provider')
