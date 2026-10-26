#!/usr/bin/env python3
"""Reference-backed STARTUP policy, native paths, and retained-link edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('binary', type=Path)
p.add_argument('--evidence', type=Path, required=True)
a = p.parse_args()
binary = a.binary.resolve()
rows = []

def run(cmd, cwd, cache='off'):
    r = subprocess.run(list(map(os.fspath, cmd)), cwd=cwd, env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=60)
    return dict(argv=list(map(os.fsdecode, cmd)), status=r.returncode, stderr=r.stderr.decode(errors='backslashreplace'))

with tempfile.TemporaryDirectory(prefix='startup-repair-') as temporary:
    w = Path(temporary)
    (w/'ld').symlink_to(binary)
    (w/'ld.lld').symlink_to(binary)
    (w/'lib').mkdir()
    for name, code, weak in [('ordinary', 7, True), ('startup', 11, False), ('edited', 13, False)]:
        (w/(name+'.s')).write_text(f'.text\n.{"weak" if weak else "globl"} _start\n_start: mov $60,%eax; mov ${code},%edi; syscall\n')
        assert run(['as', name+'.s', '-o', name+'.o'], w)['status'] == 0
    (w/'lib/start.o').write_bytes((w/'startup.o').read_bytes())
    raw = b'raw-\xff.o'
    with open(os.fsencode(w/'lib')+b'/'+raw, 'wb') as f:
        f.write((w/'startup.o').read_bytes())
    layout = b'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
    cases = [
        ('explicit-search', b'STARTUP(start.o)', True, ['-Llib'], 'gnu'),
        ('explicit-native-search', b'STARTUP("'+raw+b'")', True, ['-Llib'], 'gnu'),
        ('positional-missing', b'STARTUP(absent.o)', False, [], 'gnu'),
        ('positional-absolute', b'STARTUP("'+os.fsencode(w/'startup.o')+b'")', False, [], 'gnu'),
        ('explicit-duplicate', b'STARTUP(startup.o) STARTUP(absent.o)', True, [], 'gnu'),
        ('positional-duplicate', b'STARTUP(absent.o) STARTUP(absent.o)', False, [], 'gnu'),
        ('include-duplicate', b'STARTUP(startup.o) INCLUDE second.ld', True, [], 'gnu'),
        ('lld-single', b'STARTUP(startup.o)', True, [], 'lld'),
        ('lld-positional', b'STARTUP(startup.o)', False, [], 'lld'),
    ]
    (w/'second.ld').write_text('STARTUP(absent.o)')
    for name, text, explicit, flags, frontend in cases:
        (w/'test.ld').write_bytes(text+layout)
        route = ['-T', 'test.ld'] if explicit else ['test.ld']
        ref = 'ld' if frontend == 'gnu' else os.environ.get('BALD_REFERENCE_LLD', '/workspace/tooling/llvm/usr/lib/llvm-22/bin/ld.lld')
        link = w/('ld' if frontend == 'gnu' else 'ld.lld')
        reference = run([ref, *flags, *route, 'ordinary.o', '-o', 'reference'], w)
        candidate = run([link, '--no-fork', '--incremental', *flags, *route, 'ordinary.o', '-o', 'candidate'], w, str(w/'cache'))
        assert (reference['status'] == 0) == (candidate['status'] == 0), (name, reference, candidate)
        if reference['status'] == 0:
            reference['exit'] = run([w/'reference'], w)['status']
            candidate['exit'] = run([w/'candidate'], w)['status']
            assert reference['exit'] == candidate['exit'], (name, reference, candidate)
            for edited in [True, False]:
                payload = (w/('edited.o' if edited else 'startup.o')).read_bytes()
                (w/'lib/start.o').write_bytes(payload)
                with open(os.fsencode(w/'lib')+b'/'+raw, 'wb') as f:
                    f.write(payload)
                reused = run([link, '--no-fork', '--incremental', *flags, *route, 'ordinary.o', '-o', 'candidate'], w, str(w/'cache'))
                fresh = run([link, '--no-fork', '--incremental', *flags, *route, 'ordinary.o', '-o', 'fresh'], w)
                assert reused['status'] == fresh['status'] == 0, (name, reused, fresh)
                assert (w/'candidate').read_bytes() == (w/'fresh').read_bytes(), name
                expected = 13 if edited and name.startswith('explicit') else candidate['exit']
                assert run([w/'candidate'], w)['status'] == expected, name
        rows.append(dict(case=name, script_hex=text.hex(), reference=reference, candidate=candidate))
a.evidence.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), rows=rows), indent=2)+'\n')
print(f'{len(rows)} STARTUP reference pairs pass with retained edit/restoration controls')
