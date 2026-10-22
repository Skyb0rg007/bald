"""Nonallocated PIE absolute references remain static in direct/archive owners."""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
parser=argparse.ArgumentParser();parser.add_argument('binary',type=Path);parser.add_argument('--output',type=Path);args=parser.parse_args();binary=str(args.binary.resolve());rows=[]
fixed='.text\n.globl _start\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n'+''.join(f'.section .text.{n},"ax"\n.globl {n}\n.type {n},@function\n{n}:endbr64\nret\n.size {n},.-{n}\n' for n in ['f','g','h'])+'.data\n.globl d\n.type d,@object\nd:.quad 7\n.size d,8\n'
for storage in ['object','regular','thin']:
 for kind,addends in [('R_X86_64_64',[0,0x7fffffffffffffff,-0x7fffffffffffffff,0]),('R_X86_64_32',[0,19,0,0]),('R_X86_64_32S',[-0x500000,19,-0x500000,-0x500000])]:
  with tempfile.TemporaryDirectory(prefix='bald-PIE-static-debug-') as tmp:
   d=Path(tmp);(d/'scratch').mkdir();env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1')
   def run(command,fresh=False):
    r=subprocess.run(command,cwd=d,env=dict(env,BALD_CACHE='0') if fresh else env,capture_output=True,timeout=90)
    assert not r.returncode,(command,r.stderr.decode());return r.stderr.decode()
   (d/'fixed.s').write_text(fixed);run(['clang','-c','fixed.s','-o','fixed.o'])
   selected=['caller.o'] if storage=='object' else ['--whole-archive','lib.a','--no-whole-archive']
   flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','--no-branch-to-branch','-pie','--no-dynamic-linker','-z','rewrite-endbr','-e','_start','fixed.o',*selected]
   for step,(target,addend) in enumerate(zip(['d','h','f','d'],addends)):
    source=f'.globl f\n.globl g\n.globl h\n.globl d\n.section .debug_refs,""\n.globl pointer\n.type pointer,@object\npointer:\n.reloc ., {kind}, {target}+{addend}\n.zero 16\n.size pointer,16\n'
    (d/'caller.s').write_text(source);run(['clang','-c','caller.s','-o','caller.o'])
    if storage!='object':
     (d/'lib.a').unlink(missing_ok=True);run(['llvm-ar','rcsDT' if storage=='thin' else 'rcsD','lib.a','caller.o'])
    log=run([binary,*flags,'-o','out'])
    if step:assert 'patch-link:' in log,(storage,kind,step,log)
    run([binary,*flags,'-o','scratch/fresh'],True)
    assert (d/'out').read_bytes()==(d/'scratch/fresh').read_bytes(),(storage,kind,step,'fresh image differs')
    assert subprocess.run([str(d/'out')],cwd=d).returncode==0
    assert 'null-link:' in run([binary,*flags,'-o','out']),(storage,kind,step,'null refused')
    rows.append(dict(storage=storage,kind=kind,step=step,bytes_equal=True,native=not step or 'patch-link:' in log))
if args.output:args.output.write_text(json.dumps(rows,indent=2)+'\n')
print(f'all {len(rows)} direct/regular/thin nonallocated PIE generations passed')
