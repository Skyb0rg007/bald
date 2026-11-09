#!/usr/bin/env python3
"""Byte identities in whole import libraries, with REF/NOREF and retained edits."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from reference_lld import reference_lld
spec=importlib.util.spec_from_file_location('fixtures',Path(__file__).resolve().parent/'test-correctness-def-round2.py')
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('binary',type=Path)
p.add_argument('report',type=Path)
p.add_argument('--reference-only',action='store_true')
a=p.parse_args();candidate=str(a.binary.resolve());reference=reference_lld('lld-link');rows=[]
with tempfile.TemporaryDirectory(prefix='whole-import-identities-') as directory:
    work=Path(directory);f.coff(work/'p.obj',{b'foo':17});f.coff(work/'c.obj',{b'entry':1})
    def run(driver,flags,retained=False):
        command=[driver,*map(str,flags),*(['/incremental'] if retained else [])]
        env=dict(os.environ,BALD_CACHE=str(work/'cache') if retained else '0')
        result=subprocess.run(command,capture_output=True,timeout=120,env=env)
        assert result.returncode==0,(command,result.stderr)
    def imported(path):
        return f.imports(path) if f.Pe(path).directory(1)[0] else []
    for name in [b'ascii',b'a\xffb',b'a space',b'a"quote',b'slash\\"quote\\']:
        spelling=name if b'"' in name else b'"'+name+b'"'
        (work/'x.def').write_bytes(b'EXPORTS '+spelling+b'=foo\n')
        for producer,producer_driver in [('reference',reference)]+([] if a.reference_only else [('candidate',candidate)]):
            dest=work/producer;dest.mkdir(exist_ok=True)
            library=dest/'x.lib';dll=dest/'x.dll'
            run(producer_driver,['/dll','/noentry','/nodefaultlib',work/'p.obj','/def:'+str(work/'x.def'),'/out:'+str(dll),'/implib:'+str(library)])
            assert set(f.exports(dll))=={name}
            for gc in ['ref','noref']:
                expected=[] if gc=='ref' else [(b'x.dll',name)]
                for consumer,driver in [('reference',reference)]+([] if a.reference_only else [('candidate',candidate)]):
                    image=dest/(consumer+'-'+gc+'.exe')
                    flags=['/entry:entry','/subsystem:console','/nodefaultlib',work/'c.obj','/wholearchive:'+str(library),'/opt:'+gc,'/out:'+str(image)]
                    run(driver,flags);assert imported(image)==expected,(producer,consumer,gc,name,imported(image),expected)
                    if consumer=='candidate':
                        run(driver,flags,retained=True);assert imported(image)==expected
                        run(driver,flags,retained=True);assert imported(image)==expected
                        run(driver,flags);assert imported(image)==expected
                    rows.append(dict(producer=producer,consumer=consumer,gc=gc,name_hex=name.hex(),expected_imports=[(dll.hex(),symbol.hex()) for dll,symbol in expected],retained_edits=consumer=='candidate'))
a.report.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(a.binary.read_bytes()).hexdigest(),reference_only=a.reference_only,cases=rows),indent=2)+'\n')
print(f'{len(rows)} whole-library consumer rows passed with raw/space/quote/backslash identities'+(' (references only)' if a.reference_only else ' and retained/fresh agreement'))
