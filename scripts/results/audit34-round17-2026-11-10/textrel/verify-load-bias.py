#!/usr/bin/env python3
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

bald = Path(sys.argv[1]).resolve()
expect_fixed = '--expect-fixed' in sys.argv[2:]
root = Path(tempfile.mkdtemp(prefix='round17-load-bias-'))
env = {**os.environ, 'BALD_CACHE':'0'}
refs = {
'powerpc64le-linux-gnu-ld':Path('/workspace/.bald-tools/cross/usr/bin/powerpc64le-linux-gnu-ld'),
'sparc64-linux-gnu-ld':Path('/workspace/scratch/round17-sparc-reference/root/usr/bin/sparc64-linux-gnu-ld'),
'powerpc-linux-gnu-ld':Path('/workspace/scratch/round17-textrel-tools/root/usr/bin/powerpc-linux-gnu-ld')}
def run(args):
    result = subprocess.run([str(a) for a in args],capture_output=True,text=True,env=env)
    if result.returncode:
        raise RuntimeError(f'{args}: {result.returncode}\n{result.stdout}{result.stderr}')
    return result.stdout
source=Path('/workspace/bald/crates/bald/tests/audit34_textrelrun.rs').read_text()
block=source.split('let cases = [',1)[1].split('let mut failures',1)[0]
pattern=r'\(\s*"([^"]+)",\s*"([^"]+)",\s*&\[(.*?)\]\[\.\.\],\s*("(?:[^"\\]|\\.)*"),\s*"([^"]+)"'
cases=re.findall(pattern,block,re.S)
assert len(cases)==4
candidate=root/'ld';candidate.symlink_to(bald)
print('candidate',bald)
for name,path in refs.items():print(name,run([path,'--version']).splitlines()[0])
failures=0
for triple,name,flags,asm,consumer in cases:
    flags=re.findall(r'"([^"]+)"',flags)
    (root/f'{name}.s').write_text(json.loads(asm))
    obj=root/f'{name}.o'
    run(['llvm-mc','--triple='+triple,'--filetype=obj',root/f'{name}.s','-o',obj])
    for side,linker in [('GNU',refs[consumer]),('bald',candidate)]:
        image=root/f'{side}-{name}.so'
        run([linker,'-shared',*flags,'-o',image,obj])
        symbols=run(['readelf','--dyn-syms','-W',image])
        nameless=[line for line in symbols.splitlines() if len(line.split())==7 and line.split()[0].endswith(':') and line.split()[4] in ['GLOBAL','WEAK']]
        result=subprocess.run([str(refs[consumer]),'-shared','-o',str(root/f'consumer-{side}-{name}.so'),str(image)],capture_output=True,text=True,env=env)
        print(name,side,'nameless_global=',len(nameless),'GNU consumer exit=',result.returncode)
        for line in nameless: print(line)
        if result.returncode:print(result.stderr.strip())
        records = run(['readelf','-rW',image])
        print(records.strip())
        kind, count = {'ppc64le-halves':('R_PPC64_ADDR16_',4), 'ppc64le-misaligned':('R_PPC64_UADDR64',1), 'sparc64-misaligned':('R_SPARC_UA64',1), 'ppc32-misaligned':('R_PPC_UADDR32',1)}[name]
        assert records.count(kind) == count, (name, side, records)
        if side=='GNU':assert not nameless and result.returncode==0
        failures+=int(bool(nameless) or result.returncode!=0)
assert failures == (0 if expect_fixed else 4), failures
print('candidate failing variants',failures,'of4')
print('artifacts',root)
