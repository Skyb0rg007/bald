#!/usr/bin/env python3
"""F1830: explicit partial-link entries extract archive members."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as tmp:
    def run(*args):
        return subprocess.check_output(args, cwd=tmp, env=dict(os.environ, BALD_CACHE='0'), stderr=subprocess.STDOUT).decode()
    for name, source in [('a', '.data\n.long 1\n'), ('entry', '.text\n.globl foo\nfoo: ret\n')]:
        Path(tmp, name+'.s').write_text(source)
        run('as', name+'.s', '-o', name+'.o')
    run('ar', 'rcs', 'libentry.a', 'entry.o')
    for mode in ['gnu', 'lld']:
        for flags in [('-e', 'foo'), ('--entry=foo',)]:
            run(binary,  *(['-flavor', 'gnu'] if mode == 'lld' else []) , '-r', *flags, 'a.o', 'libentry.a', '-o', 'out.o')
            assert ' T foo' in run('nm', 'out.o'), (mode, flags)
        run(binary,  *(['-flavor', 'gnu'] if mode == 'lld' else []) , '-r', 'a.o', 'libentry.a', '-o', 'out.o')
        assert 'foo' not in run('nm', 'out.o')
print('F1830 passed')
