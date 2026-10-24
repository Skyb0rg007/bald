#!/usr/bin/env python3
"""F157: real type units, debugger lookups and gold compatibility boundaries."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
from correctness_elf_support import Elf
p=argparse.ArgumentParser(__doc__)
p.add_argument('binary',type=Path);p.add_argument('--gold',type=Path,required=True);p.add_argument('--gdb',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
a=p.parse_args();binary=str(a.binary.resolve());gold=str(a.gold.resolve());gdb=str(a.gdb.resolve());rows=[]
with tempfile.TemporaryDirectory(prefix='bald-f157-debugger-') as temporary:
 root=Path(temporary)
 (root/'unit.c').write_text('struct Record { int id; const char *name; }; struct Record record={7,"kept"}; int value(void){return record.id;} int main(void){return value();}\n')
 def run(args,ok=True):
  r=subprocess.run(list(map(str,args)),cwd=root,env=dict(os.environ,BALD_CACHE='0',DEBUGINFOD_URLS=''),capture_output=True,text=True,timeout=60)
  if ok:assert r.returncode==0,(args,r.stdout,r.stderr)
  return r
 for version in range(2,6):
  for compressed in [False,True]:
   flags=['-g',f'-gdwarf-{version}','-O0',*(['-gz=zlib'] if compressed else [])]
   if version==4:flags+=['-fdebug-types-section']
   run(['gcc',*flags,'-c','unit.c','-o','unit.o'])
   if version==4:assert '.debug_types' in Elf(root/'unit.o').sections,'fixture must contain real type units'
   for partial in [False,True]:
    source='unit.o'
    if partial:
     run([binary,'--no-fork','-r',source,'-o','partial.o']);source='partial.o'
    run([binary,'--no-fork','--strip-debug-gdb','-e','main',source,'-o','bald'])
    verify=run(['llvm-dwarfdump','--verify','bald']).stdout
    queried=run([gdb,'-nx','-batch','-ex','file bald','-ex','info address main','-ex','info line main','-ex','ptype struct Record','-ex','info address record']).stdout
    assert 'Line ' in queried and 'starts at address' in queried and 'int id;' in queried and 'char *name;' in queried,queried
    assert 'Symbol "record"' in queried,queried
    run([gold,'--strip-debug-gdb','-e','main',source,'-o','gold'])
    golden=run(['llvm-dwarfdump','--verify','gold'],False)
    if version<5:assert golden.returncode==0,golden.stdout+golden.stderr
    else:
     # Gold's GDB-7.4 allowlist drops a live DWARF5 dependency. Bald
     # intentionally extends it so modern readers still resolve the CU.
     assert '.debug_line_str' in Elf(root/'bald').sections
     assert '.debug_line_str' not in Elf(root/'gold').sections
     assert golden.returncode!=0,golden.stdout
    rows.append(dict(version=version,compressed=compressed,partial=partial,actual_type_units=version==4,
                     verified=verify,gdb=queried,gold_verify_status=golden.returncode,
                     gold_diagnostic=golden.stdout+golden.stderr))
a.output.write_text(json.dumps(rows,indent=2)+'\n');print(f'{len(rows)} debugger/gold matrices passed')
