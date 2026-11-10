"""Strict exported-definition/TLS and fresh-process runtime checks for LTO512."""
from pathlib import Path
import ctypes
import json
import subprocess
import sys
from elf_oracles import elf

def runtime(image):
    library = ctypes.CDLL(str(Path(image).resolve()))
    tls = ctypes.c_uint.in_dll(library, 'lto_tls')
    assert tls.value == 7
    for index in range(512):
        function = getattr(library, f'lto_fn{index:03d}')
        function.argtypes = [ctypes.c_uint]
        function.restype = ctypes.c_uint
        assert function(3) == (10 if index == 0 else 3 + index), index
    tls.value = 19
    assert library.lto_fn000(3) == 22, 'The same-TU TLS definition must be used at runtime.'
    tls.value = 7
    return {'called_exported_functions': 512, 'initial_TLS': 7, 'mutated_TLS': 19, 'TLS_read_after_write': 22}

def validate(image):
    parsed = elf(image)
    symbols = [s for s in parsed['symbols'] if s['table'] == '.dynsym']
    functions = [s for s in symbols if s['name'].startswith('lto_fn')]
    assert len(functions) == 512 and {s['name'] for s in functions} == {f'lto_fn{i:03d}' for i in range(512)}
    assert all(s['type'] == 2 and s['bind'] == 1 and s['visibility'] == 0 and s['size'] > 0 and s['section'] == '.text' for s in functions)
    tls = [s for s in symbols if s['name'] == 'lto_tls']
    assert len(tls) == 1
    assert {k: tls[0][k] for k in ('type', 'bind', 'visibility', 'size', 'section')} == {'type': 6, 'bind': 1, 'visibility': 0, 'size': 4, 'section': '.tdata'}
    child = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--runtime-only', str(image)], capture_output=True, text=True)
    assert child.returncode == 0, (child.stdout, child.stderr)
    return {'exported_FUNCTION_count': 512, 'TLS': {k: tls[0][k] for k in ('type', 'bind', 'visibility', 'size', 'section')}, 'runtime': json.loads(child.stdout)}

if __name__ == '__main__':
    result = runtime(sys.argv[2]) if sys.argv[1] == '--runtime-only' else validate(sys.argv[1])
    print(json.dumps(result, sort_keys=True))
