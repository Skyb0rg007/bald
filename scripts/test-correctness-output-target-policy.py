#!/usr/bin/env python3
"""Fresh/reference/retained script output-target policy and ELF headers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('binary', type=Path)
p.add_argument('--lld', type=Path, required=True)
p.add_argument('--evidence', type=Path, required=True)
a = p.parse_args()
binary = a.binary.resolve()
rows = []

def run(cmd, cwd, cache='off'):
    r = subprocess.run(list(map(os.fspath, cmd)), cwd=cwd, env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=60)
    return dict(argv=list(map(os.fsdecode, cmd)), status=r.returncode, stderr=r.stderr.decode(errors='backslashreplace'))

def header(path):
    b = path.read_bytes()
    return [b[4], b[5], struct.unpack_from('<H', b, 18)[0]]

with tempfile.TemporaryDirectory(prefix='output-target-policy-') as temporary:
    w = Path(temporary)
    for frontend in ['ld', 'ld.lld']:
        (w/frontend).symlink_to(binary)
    (w/'e.s').write_text('.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
    assert run(['as', 'e.s', '-o', 'e.o'], w)['status'] == 0
    layout = 'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
    cases = [
        '', 'OUTPUT_FORMAT(elf64-x86-64)', 'OUTPUT_FORMAT("elf64-x86-64")',
        'OUTPUT_FORMAT(elf64-x86-64-junk)', 'OUTPUT_FORMAT(fake-x86-64)',
        'OUTPUT_FORMAT("i386:x86-64")', 'OUTPUT_ARCH(i386:x86-64)',
        'OUTPUT_ARCH("i386:x86-64")', 'OUTPUT_ARCH(i386:x86-64:intel)',
        'OUTPUT_ARCH(garbage-x86-64)', 'OUTPUT_ARCH(i386:x86-64-junk)',
        'OUTPUT_ARCH(i386:x86-64 /* ) */)', 'OUTPUT_ARCH(/* ) */ i386:x86-64)',
        'OUTPUT_ARCH(i386:x86-64 # )\n)', 'OUTPUT_ARCH(i386)',
        'OUTPUT_ARCH(i386) OUTPUT_ARCH(i386:x86-64)',
        'OUTPUT_ARCH(i386:x86-64) OUTPUT_ARCH(i386)',
        'OUTPUT_ARCH(garbage) OUTPUT_ARCH(i386:x86-64)',
    ]
    for lld in [False, True]:
        reference = a.lld if lld else Path('/usr/bin/ld')
        candidate = w/('ld.lld' if lld else 'ld')
        for positional in [False, True]:
            for include in [False, True]:
                for i, directive in enumerate(cases):
                    text = directive+'\n'+layout
                    (w/'body.ld').write_text(text)
                    (w/'script.ld').write_text('INCLUDE body.ld\n' if include else text)
                    route = ['script.ld'] if positional else ['-T', 'script.ld']
                    for name in ['ref', 'candidate', 'fresh']:
                        (w/name).unlink(missing_ok=True)
                    ref = run([reference, *(['--threads=1'] if lld else []), *route, 'e.o', '-o', 'ref'], w)
                    result = run([candidate, '--no-fork', '--threads=1', '--incremental', *route, 'e.o', '-o', 'candidate'], w, str(w/'cache'))
                    assert (ref['status'] == 0) == (result['status'] == 0), (lld, positional, include, directive, ref, result)
                    if ref['status'] == 0:
                        assert header(w/'ref') == header(w/'candidate'), directive
                        assert run([w/'ref'], w)['status'] == run([w/'candidate'], w)['status'] == 7
                        fresh = run([candidate, '--no-fork', '--threads=1', '--incremental', *route, 'e.o', '-o', 'fresh'], w)
                        assert fresh['status'] == 0
                        assert (w/'candidate').read_bytes() == (w/'fresh').read_bytes(), directive
                    else:
                        assert not (w/'candidate').exists(), directive
                    rows.append(dict(lld=lld, positional=positional, include=include, text=text, reference=ref, candidate=result))
    # -T script order and INCLUDE both preserve the final GNU ARCH state.
    (w/'first.ld').write_text('OUTPUT_ARCH(i386)')
    (w/'second.ld').write_text('OUTPUT_ARCH(i386:x86-64) '+layout)
    for ref, candidate in [(Path('/usr/bin/ld'), w/'ld'), (a.lld, w/'ld.lld')]:
        for reverse in [False, True, False]:
            names = ['second.ld', 'first.ld'] if reverse else ['first.ld', 'second.ld']
            route = [v for name in names for v in ['-T', name]]
            reference = run([ref, *(['--threads=1'] if ref == a.lld else []), *route, 'e.o', '-o', 'ref'], w)
            result = run([candidate, '--no-fork', '--threads=1', '--incremental', *route, 'e.o', '-o', 'candidate'], w, str(w/'order-cache'))
            assert (reference['status'] == 0) == (result['status'] == 0), (names, reference, result)
            rows.append(dict(order=names, reference=reference, candidate=result))
a.evidence.parent.mkdir(parents=True, exist_ok=True)
a.evidence.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), rows=rows), indent=2)+'\n')
print(f'{len(rows)} output-target reference pairs pass, including fresh/retained output checks')
