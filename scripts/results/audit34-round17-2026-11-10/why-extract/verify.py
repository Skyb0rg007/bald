#!/usr/bin/env python3
"""Actual LLD 23 completion order, causal attribution, and root provenance."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('--bald', type=Path, required=True)
p.add_argument('--reference', type=Path, default=Path('/workspace/bald/target/reference-lld/a4af03bf3aa012ec/ld.lld'))
p.add_argument('--allow-known-bugs', action='store_true')
a = p.parse_args()
env = dict(os.environ, BALD_CACHE='0')

def run(args, cwd):
    r = subprocess.run([str(x) for x in args], cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return r.stdout

with a.bald.open('rb') as f:
    print('Candidate:', a.bald.resolve(), 'sha256='+hashlib.file_digest(f, 'sha256').hexdigest())
print('Reference:', run([a.reference, '--version'], '/').strip())
mismatches = []
with tempfile.TemporaryDirectory(prefix='round17-why-') as tmp:
    base = Path(tmp)
    bald = base/'ld.lld'
    bald.symlink_to(a.bald.resolve())
    sources = {
        'main': 'int x(void),y(void);int main(void){return x()+y();}',
        'x': 'int p(void),q(void);int x(void){return p()+q();}',
        'p': 'int q(void);int p(void){return q()+1;}',
        'q': 'int q(void){return 2;}',
        'y': 'int z(void);int y(void){return z();}',
        'z': 'int z(void){return 3;}',
    }
    for name, source in sources.items():
        (base/(name+'.c')).write_text(source)
        run(['gcc', '-O1', '-c', name+'.c', '-o', name+'.o'], base)
    cases = [
        ('recursive', [('lib.a', ['p.o','q.o','x.o'])]),
        ('independent', [('lib.a', ['p.o','q.o','x.o','z.o','y.o'])]),
        ('future-same', [('lib.a', ['x.o','p.o','q.o'])]),
        ('future-split', [('lib.a', ['x.o']), ('lib.b', ['p.o','q.o'])]),
    ]
    for label, archives in cases:
        for archive, members in archives:
            (base/archive).unlink(missing_ok=True)
            run(['ar','rcs',archive,*members], base)
        args = ['-o','out','-e','main','main.o',*[name for name,_ in archives], '--unresolved-symbols=ignore-all','--why-extract=-']
        expected = run([a.reference,*args], base)
        if label == 'recursive':
            assert 'lib.a(p.o)\tlib.a(q.o)\tq\n' in expected, expected
        print(label, 'reference', repr(expected), flush=True)
        for threads in [1,4]:
            got = run([bald,'--no-fork','--threads='+str(threads),*args], base)
            print(label, 'threads='+str(threads), repr(got), flush=True)
            if got != expected:
                mismatches.append((label,threads))
                assert a.allow_known_bugs, (label,threads,expected,got)
    # Existing diagnostics: --defsym is internal, -u and --undefined-glob
    # retain their option provenance, while a real object reference wins.
    (base/'empty.s').write_text('.globl _start\n_start: ret\n')
    (base/'ref.s').write_text('.data\n.quad q\n')
    for name in ['empty','ref']:
        run(['gcc','-c',name+'.s','-o',name+'.o'], base)
    (base/'lib.a').unlink(missing_ok=True)
    run(['ar','rcs','lib.a','q.o'], base)
    for label, prefix, option in [('defsym',[],['--defsym=zz=q']),('undefined',[],['-u','q']),('glob',[],['--undefined-glob=q']),('real-reference',['ref.o'],['--defsym=zz=q'])]:
        args = ['-o','out','-e','_start','empty.o',*prefix,'lib.a',*option,'--why-extract=-']
        expected = run([a.reference,*args], base)
        got = run([bald,*args], base)
        print(label, 'reference', repr(expected), 'candidate', repr(got), flush=True)
        if got != expected:
            mismatches.append((label,'default'))
            assert a.allow_known_bugs, (label,expected,got)
print('All LLD reference commands succeeded; no skips. Candidate mismatches:',len(mismatches))
assert not mismatches or a.allow_known_bugs
