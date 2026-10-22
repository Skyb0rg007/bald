"""Scalar retargets preserve the full link's last-writer bytes and CET counts."""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
parser=argparse.ArgumentParser();parser.add_argument('binary',type=Path);parser.add_argument('--output',type=Path);parser.add_argument('--pie',action='store_true');parser.add_argument('--nonallocated-only',action='store_true');config=parser.parse_args();binary=str(config.binary.resolve());rows=[]
cases={
 'shadowed64':[(0,'R_X86_64_64','first',0),(0,'R_X86_64_64','g',0)],
 'both64':[(0,'R_X86_64_64','first',0),(0,'R_X86_64_64','last',0)],
 'upper64':[(0,'R_X86_64_64','first','addend'),(0,'R_X86_64_32','g',0)],
 'split64':[(0,'R_X86_64_64','first','addend'),(2,'R_X86_64_32','g',0)],
 'splitpc32':[(0,'R_X86_64_PC32','first',0),(2,'R_X86_64_64','g',0)],
 'unordered':[(8,'R_X86_64_64','g',0),(0,'R_X86_64_64','first','addend'),(4,'R_X86_64_32','g',0)],
 'disjoint':[(0,'R_X86_64_64','first',0),(8,'R_X86_64_64','last',0)],
 'nonallocated':[(0,'R_X86_64_64','first',0)],
 'nonallocated-pc32-split':[(0,'R_X86_64_PC32','first',0),(2,'R_X86_64_64','g',0)],
 'nonallocated-unsigned32':[(0,'R_X86_64_32','first',0)],
 'nonallocated-signed32':[(0,'R_X86_64_32S','first',-0x500000)],
 'unsigned32':[(0,'R_X86_64_32','first',0)],
 'signed32':[(0,'R_X86_64_32S','first',-0x500000)],
 'relative64':[(0,'R_X86_64_PC64','first','addend')],
 'relative64shadowed':[(0,'R_X86_64_PC64','first','addend'),(0,'R_X86_64_PC64','g',0)],
 'signed32split':[(0,'R_X86_64_32S','first',-0x500000),(2,'R_X86_64_64','last',0)],
 'relative64split':[(0,'R_X86_64_PC64','first','addend'),(2,'R_X86_64_32','last',0)],

}
if config.pie:
 cases={name:fields for name,fields in cases.items() if name.startswith(('relative64','nonallocated'))}
 cases['relative64split']=[(0,'R_X86_64_PC64','first','addend'),(2,'R_X86_64_PC64','g',0)]
if config.nonallocated_only:cases={name:fields for name,fields in cases.items() if name.startswith('nonallocated')}
fixed='.text\n.globl _start\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n'+''.join(f'.section .text.{name},"ax"\n.globl {name}\n.type {name},@function\n{name}:endbr64\nret\n.size {name},.-{name}\n' for name in ['f','g','h'])+'.data\n.globl d\n.type d,@object\nd:.quad 7\n.size d,8\n.bss\n.lcomm unallocated,64\n'
for name,fields in cases.items():
 with tempfile.TemporaryDirectory(prefix='bald-scalar-ordered-') as tmp:
  d=Path(tmp);(d/'scratch').mkdir();env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1')
  def run(args,fresh=False):
   result=subprocess.run(args,cwd=d,env=dict(env,BALD_CACHE='0') if fresh else env,capture_output=True,timeout=90)
   assert result.returncode==0,result.stderr.decode();return result.stderr.decode()
  flags=[*(['-pie','--no-dynamic-linker'] if config.pie else []),'--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','input.o']
  for step,(first,last,addend) in enumerate([('f','g',0x1111111100000000),('h','f',0x2222222200000000),('f','g',0x1111111100000000)]):
   if name.startswith('nonallocated') and step==0:first='d'
   body='.section .debug_refs,""\n' if name.startswith('nonallocated') else '.data\n'
   body+='.globl pointer\npointer:\n'
   for offset,kind,symbol,value in fields:
    symbol=first if symbol=='first' else last if symbol=='last' else symbol;value=addend if value=='addend' else value
    body+=f'.reloc pointer+{offset}, {kind}, {symbol}+{value}\n'
   body+='.zero 16\n';(d/'input.s').write_text(fixed+body);run(['clang','-c','input.s','-o','input.o']);log=run([binary,*flags,'-o','out'])
   if step:assert 'patch-link:' in log,(name,step,log)
   run([binary,*flags,'-o','scratch/fresh'],True)
   assert (d/'out').read_bytes()==(d/'scratch/fresh').read_bytes(),(name,step,'fresh bytes differ')
   assert subprocess.run([str(d/'out')],cwd=d).returncode==0
   assert 'null-link:' in run([binary,*flags,'-o','out']),(name,step,'null declined')
   rows.append(dict(case=name,step=step,bytes_equal=True,native=not step or 'patch-link:' in log))
# Overflow must reach the full writer's diagnostic rather than commit a
# truncated numeric patch. Restoring a valid object must still match fresh.
for kind, invalid in ([] if config.pie or config.nonallocated_only else [('R_X86_64_32',1<<32),('R_X86_64_32S',(1<<31)-1)]):
 with tempfile.TemporaryDirectory(prefix='bald-scalar-overflow-') as tmp:
  d=Path(tmp);(d/'scratch').mkdir();env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1')
  flags=[*(['-pie','--no-dynamic-linker'] if config.pie else []),'--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','input.o']
  for stage,addend in [('cold',0),('overflow',invalid),('restore',0)]:
   (d/'input.s').write_text(fixed+f'.data\n.reloc ., {kind}, h+{addend}\n.zero 16\n')
   subprocess.run(['clang','-c','input.s','-o','input.o'],cwd=d,check=True,capture_output=True)
   cached=subprocess.run([binary,*flags,'-o','out'],cwd=d,env=env,capture_output=True,timeout=90)
   fresh=subprocess.run([binary,*flags,'-o','scratch/fresh'],cwd=d,env=dict(env,BALD_CACHE='0'),capture_output=True,timeout=90)
   if stage=='overflow':
    assert cached.returncode!=0 and fresh.returncode!=0,(kind,'truncated overflow accepted')
    assert b'out of range for '+kind.encode() in cached.stderr and b'out of range for '+kind.encode() in fresh.stderr,(kind,cached.stderr,fresh.stderr)
   else:
    assert cached.returncode==0 and fresh.returncode==0,(kind,cached.stderr,fresh.stderr)
    assert (d/'out').read_bytes()==(d/'scratch/fresh').read_bytes(),(kind,stage,'fresh bytes differ')
   rows.append(dict(case=kind+'-'+stage,overflow_rejected=stage=='overflow',bytes_equal=stage!='overflow'))
if config.output:config.output.write_text(json.dumps(rows,indent=2)+'\n')
print(f'all{len(rows)} ordered-overlap/nonallocated/native/fresh/null generations passed')
