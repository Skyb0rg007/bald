#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Post-link a copy of a measured Emscripten module, then execute it in Node."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sdk, node, source, width, application = sys.argv[1:]
if width not in ('32', '64') or application not in ('json', 'lua', 'zlib'):
    raise SystemExit('unsupported application runtime contract')
with tempfile.TemporaryDirectory(prefix='wasm-app-runtime-') as tmp:
    module = Path(tmp)/'application.wasm'
    shutil.copyfile(source, module)  # Post-link may rewrite its input.
    output = module.with_suffix('.js')
    flags = ['-O2', '-sENVIRONMENT=node', '-sEXIT_RUNTIME=1', '-sSTACK_SIZE=1048576']
    if width == '64': flags += ['-sMEMORY64=1']
    if application == 'json': flags += ['-fwasm-exceptions']
    result = subprocess.run([str(Path(sdk)/'upstream/emscripten/emcc'), '--post-link', str(module),
                             *flags, '-o', str(output)], capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise SystemExit(result.stderr)
    result = subprocess.run([node, str(output)], capture_output=True, text=True, timeout=30)
    if result.returncode or application+'=ok' not in result.stdout:
        raise SystemExit(result.stderr+'\n'+result.stdout)
    print(application+'=ok')
