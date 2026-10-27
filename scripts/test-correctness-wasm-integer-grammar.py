#!/usr/bin/env python3
"""F357 complete wasm links reject signed and padded integer operands."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from reference_lld import reference_lld

binary = Path(sys.argv[1]).resolve()
options = [('--initial-memory', '131072'), ('--max-memory', '131072'),
           ('--initial-heap', '131072'), ('--table-base', '1'),
           ('--global-base', '131072'), ('--page-size', '65536'),
           ('--error-limit', '1'), ('--threads', '1'), ('--thinlto-jobs', '1')]
with tempfile.TemporaryDirectory(prefix='bald-wasm-integer-') as temporary:
    work = Path(temporary)
    (work / 'wasm-ld').symlink_to(binary)
    (work / 'entry.c').write_text('int exported(void) { return 7; }\n')
    subprocess.run(['clang', '--target=wasm32', '-c', str(work / 'entry.c'),
                    '-o', str(work / 'entry.o')], check=True)
    count = 0
    diagnostics = []
    for option, value in options:
        for operand in (value, '+' + value, value + ' ', '\u00a0' + value):
            for joined in (True,):
                flags = [option + '=' + operand] if joined else [option, operand]
                results = []
                for name, tool in [('candidate', work / 'wasm-ld'), ('reference', reference_lld('wasm-ld'))]:
                    out = work / (name + '.wasm')
                    out.unlink(missing_ok=True)
                    result = subprocess.run(list(map(str, [tool, '--no-entry', '--export=exported',
                                                work / 'entry.o', *flags, '-o', out])),
                                            capture_output=True, timeout=30,
                                            env={**os.environ, 'BALD_CACHE': 'off'})
                    results.append(result.returncode == 0)
                    diagnostics.append(result.stderr.decode(errors='replace'))
                    assert out.exists() == (result.returncode == 0), (flags, result.stderr)
                    if result.returncode == 0:
                        assert out.read_bytes().startswith(b'\0asm\x01\0\0\0')
                assert results == [operand == value] * 2, (flags, results, diagnostics[-2:])
                count += 1
print(f'Wasm integer grammar: {count} complete-link differential pairs passed')
