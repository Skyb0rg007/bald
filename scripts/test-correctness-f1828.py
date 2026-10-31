#!/usr/bin/env python3
"""F1828: exported executable TLS keeps symbolic initial-exec slots."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    def run(*args):
        p=subprocess.run(args,cwd=tmp,env=dict(os.environ,BALD_CACHE='0'),capture_output=True,text=True)
        assert p.returncode==0,(args,p.stderr)
        return p.stdout
    (root/'l.cc').write_text('inline thread_local int tl0=500; int libget(){return tl0++;}')
    (root/'m.cc').write_text('#include <stdio.h>\ninline thread_local int tl0=500; int libget(); int main(){int a=libget(); int b=tl0++; int c=libget(); printf("%d %d %d\\n",a,b,c);}')
    run('g++','-O1','-fPIC','-c','l.cc','m.cc')
    run('g++','-shared','-Wl,-Bsymbolic','l.o','-o','libl.so')
    (root/'ld').symlink_to(binary)
    for model in ['global-dynamic', 'initial-exec', 'local-exec']:
        run('g++','-O1','-fPIC','-ftls-model='+model,'-c','m.cc','-o','m.o')
        for pie in ['-pie','-no-pie']:
            run('g++','-B'+tmp+'/',pie,'m.o','-L.','-ll','-Wl,-rpath,.','-o','out')
            expected='500 500 501\n' if model == 'local-exec' else '500 501 502\n'
            assert run('./out')==expected, (model,pie)
            relocs=run('readelf','-rW','out')
            symbolic=any('TPOFF64' in x and 'tl0' in x for x in relocs.splitlines())
            assert symbolic == (model != 'local-exec'), (model,pie,relocs)
    (root/'m.cc').write_text('inline thread_local int tl0=500; int main(){return tl0-500;}')
    run('g++','-O1','-fPIC','-c','m.cc','-o','m.o')
    for pie in ['-pie','-no-pie']:
        run('g++','-B'+tmp+'/',pie,'m.o','-Wl,--as-needed','-L.','-ll','-o','out')
        run('./out')
        assert 'libl.so' not in run('readelf','-dW','out')
        assert 'tl0' not in run('readelf','--dyn-syms','--wide','out')
        assert not any('TPOFF64' in x and 'tl0' in x for x in run('readelf','-rW','out').splitlines())
print('F1828 passed')
