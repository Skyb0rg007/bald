#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Prepare a mostly-unused bitcode archive for bench-wasm-captured.py."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--directory', type=Path, required=True)
p.add_argument('--clang', type=Path, required=True)
a = p.parse_args()
d = a.directory.resolve(); d.mkdir(parents=True, exist_ok=True)
source = d/'unused.c'
source.write_text('\n'.join(f'int unused_{i}(int x){{return x+{i};}}' for i in range(256)))
obj = d/'unused.bc'
subprocess.run([str(a.clang), '--target=wasm32', '-O2', '-flto', '-c', str(source), '-o', str(obj)], check=True)
members = []
for i in range(128):
    member = d/f'unused-{i}.bc'; shutil.copyfile(obj, member); members.append(str(member))
archive = d/'unused.a'; archive.unlink(missing_ok=True)
subprocess.run([str(a.clang.with_name('llvm-ar')), 'rcs', str(archive), *members], check=True)
source = d/'main.c'
source.write_text('int result(void){return 42;}')
native = d/'main.o'
subprocess.run([str(a.clang), '--target=wasm32', '-O2', '-c', str(source), '-o', str(native)], check=True)
(d/'invocation.json').write_text(json.dumps({'arguments': ['--threads=2', '--no-entry', '--export=result', str(native), str(archive), '-o', str(d/'out.wasm')],
    'captured': [{'argument': 3, 'path': str(native)}, {'argument': 4, 'path': str(archive)}]}, indent=2)+'\n')
