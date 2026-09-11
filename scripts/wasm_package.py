"""Runtime inspection shared by WebAssembly packaging and isolation tests."""
from pathlib import Path
import re
import subprocess


def run(*args):
    return subprocess.check_output(list(map(str, args)), text=True).strip()


def dependencies(path):
    # Inspect only trusted binaries from the build / selected SDK.
    result = run('ldd', path)
    if 'not found' in result:
        raise RuntimeError(f'Unresolved runtime dependency in {path}:\n{result}')
    return {m[1]: Path(m[2]) for m in
            re.finditer(r'^\s*(\S+) => (/.+?) \(', result, re.MULTILINE)}
