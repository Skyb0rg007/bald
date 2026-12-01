#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Acceptance-test driver: insert a bald partial link before the final link.

BALD_REAL_LINKER selects the backend. This is a test harness for the compiler
argument forms used by test-wasm-toolchains.py and test-wasm-emscripten.py.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from script_support import expand_response_files


def shared_library(path):
    with open(path, 'rb') as source:
        head = source.read(64)
    if not head.startswith(b'\0asm\1\0\0\0\0'):
        return False
    pos = 9
    try:
        while head[pos] & 128: pos += 1
        pos += 1
        return head[pos:pos+9] == b'\x08dylink.0'
    except IndexError:
        return False  # The actual linker reports malformed inputs.


real = os.environ['BALD_REAL_LINKER']
args = list(expand_response_files(sys.argv[1:]))
if args[:2] == ['-flavor', 'wasm']:
    # rustc passes a leading LLD flavor. Each invocation below selects
    # the Wasm backend explicitly.
    args = args[2:]
if any(arg in ('--version', '-v', '--help', '-h', '-r', '--relocatable') for arg in args):
    raise SystemExit(subprocess.call([real, '-flavor', 'wasm', *args]))
partial, final = [], []
# Options with a separate value must be consumed before identifying input files.
value_options = {'-o', '--output', '-L', '-l', '-u', '--undefined', '-m', '-mllvm',
    '-z', '--rpath', '-rpath', '--export', '--export-if-defined', '--entry', '-e', '--initial-memory',
    '--max-memory', '--initial-heap', '--global-base', '--table-base', '--threads',
    '--lto-library', '--lto-backend', '--thinlto-jobs', '--thinlto-cache-dir', '--allow-undefined-file', '--unresolved-symbols'}
shared_options = {'--verbose', '-m', '-mllvm', '-u', '--undefined', '--export',
    '--export-if-defined', '--export-all', '--export-dynamic', '--no-export-dynamic',
    '--strip-debug', '-S', '--lto-library', '--lto-backend', '--thinlto-jobs', '--thinlto-cache-dir', '--threads', '--no-threads'}
library_options = {'-L', '-l', '--whole-archive', '--no-whole-archive', '-Bstatic', '--Bstatic', '-Bdynamic', '--Bdynamic',
    '--static', '-static', '--non_shared', '-non_shared', '--dn', '-dn',
    '--call_shared', '-call_shared', '--dy', '-dy'}
synthetic_exports = {'__wasm_call_ctors', '__heap_base', '__data_end'}
i = 0
while i < len(args):
    arg = args[i]; key = arg.split('=', 1)[0]; group = [arg]; i += 1
    if key in value_options and '=' not in arg:
        group.append(args[i]); i += 1
    library = key in library_options or arg.startswith(('-L', '-l')) and not arg.startswith('--')
    if library:
        partial.extend(group)
    elif key in shared_options or arg.startswith(('-mwasm', '-u')) and not arg.startswith('--'):
        # The final linker supplies these symbols. Keep any input definition
        # in the partial link without requiring it to exist at that stage.
        export = group[1] if len(group) == 2 else arg.partition('=')[2]
        if key == '--export' and export in synthetic_exports:
            partial.append(f'--export-if-defined={export}')
        else:
            partial.extend(group)
        final.extend(group)
    elif not arg.startswith('-'):
        if shared_library(arg):
            final.append(arg)
            continue
        partial.append(arg)
        # JS stubs supply import policy as well as lazy archive dependencies.
        with open(arg, 'rb') as source:
            if source.read(5) == b'#STUB': final.append(arg)
    else:
        final.extend(group)
with tempfile.TemporaryDirectory(prefix='bald-partial-driver-') as tmp:
    combined = str(Path(tmp)/'combined.o')
    subprocess.run([real, '-flavor', 'wasm', '-r', *partial, '-o', combined], check=True)
    subprocess.run([real, '-flavor', 'wasm', *final, combined], check=True)
