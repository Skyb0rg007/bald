from pathlib import Path
import argparse, hashlib, json, os, subprocess
p=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument('--bald',required=True)
parser.add_argument('--reference-lld',default='/workspace/bald/target/reference-lld/a4af03bf3aa012ec/ld.lld')
parser.add_argument('--expect-fixed',action='store_true')
a=parser.parse_args();bald=Path(a.bald).resolve();lld=Path(a.reference_lld).absolute()
env=dict(os.environ,BALD_CACHE='0');records=[]
def run(cmd,okay=True):
 r=subprocess.run(cmd,cwd=p,env=env,capture_output=True,text=True)
 if okay:assert r.returncode==0,(cmd,r.returncode,r.stderr)
 return r
def symbol(path):
 for line in run(['nm',str(path)]).stdout.splitlines():
  fields=line.split()
  if len(fields)==3 and fields[-1]=='far':return int(fields[0],16)
 raise AssertionError(path)
assert 'LLD 23.1.1' in run([str(lld),'--version']).stdout
for name,source in [
 ('start','.text\n.globl _start\n.type _start,%function\n_start:\nadrp x0,:got:far\nldr x0,[x0,:got_lo12:far]\nmovz x1,#2,lsl #32\ncmp x0,x1\ncset x0,ne\nmov x8,#93\nsvc #0\n'),
 ('marker','.section .hi,"a"\n.globl far\nfar:\n')]:
 (p/(name+'.s')).write_text(source);run(['aarch64-linux-gnu-as',name+'.s','-o',name+'.o'])
(p/'far.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x10000); .got : { *(.got) *(.got.plt) } .data : { *(.data) } .bss : { *(.bss) } .hi 0x200000000 : { *(.hi) } }\n')
for personality in ['ld','ld.lld']:
 folder=p/personality;folder.mkdir(exist_ok=True);link=folder/personality
 if link.is_symlink():link.unlink()
 assert not link.exists();link.symlink_to(bald)
for placement,args in [('script',['-T','far.ld']),('section-start',['--section-start=.hi=0x200000000'])]:
 for label,linker in [('GNU','aarch64-linux-gnu-ld'),('LLD',str(lld)),('bald-GNU',str(p/'ld/ld')),('bald-LLD',str(p/'ld.lld/ld.lld'))]:
  required=a.expect_fixed or label in ['GNU','LLD'];out=p/f'far-{placement}-{label}.out'
  r=run([linker,'-static','-e','_start','start.o','marker.o',*args,'-o',str(out)],False)
  rec={'case':'far-empty-label','placement':placement,'linker':label,'link_exit':r.returncode,'stderr':r.stderr}
  if required:assert r.returncode==0,(rec,r.stderr)
  if r.returncode==0:
   rec['symbol']=symbol(out);rec['runtime_exit']=run(['qemu-aarch64',str(out)],False).returncode
   if required:assert rec['symbol']==0x200000000 and rec['runtime_exit']==0,rec
  records.append(rec)
(p/'a.s').write_text('.text\n.globl _start\n_start: ret\n.data\n.quad far\n');run(['as','a.s','-o','a.o'])
for stem,flags,alignment,address,expected_value in [('alloc','a',1,0x20000000,0x20000000),('nonalloc','',1,0x20000000,0x20000000),('aligned-alloc','a',4096,0x20000003,0x20001000),('aligned-nonalloc','',4096,0x20000003,0x20001000)]:
 (p/f'hi-{stem}.s').write_text(f'.section .hi,"{flags}"\n.balign {alignment}\n.globl far\nfar:\n');run(['as',f'hi-{stem}.s','-o',f'hi-{stem}.o'])
 for label,linker in [('GNU','/usr/bin/ld'),('LLD',str(lld)),('bald-GNU',str(p/'ld/ld')),('bald-LLD',str(p/'ld.lld/ld.lld'))]:
  required=a.expect_fixed or label in ['GNU','LLD'];out=p/f'empty-{stem}-{label}.out'
  r=run([linker,'-static','a.o',f'hi-{stem}.o',f'--section-start=.hi={address:#x}','-o',str(out)],False)
  rec={'case':'empty-orphan','flags':flags,'alignment':alignment,'requested':address,'linker':label,'link_exit':r.returncode,'stderr':r.stderr}
  if required:assert r.returncode==0,rec
  if r.returncode==0:
   rec['symbol']=symbol(out);rec['data']=run(['objdump','-s','-j','.data',str(out)]).stdout
   expected=expected_value if flags=='a' or 'GNU' in label else 0
   if required:
    assert rec['symbol']==expected,rec
    wanted=expected.to_bytes(8,'little').hex();assert (wanted[:8]+' '+wanted[8:]) in rec['data'],rec
  records.append(rec)
with bald.open('rb') as file:sha=hashlib.file_digest(file,'sha256').hexdigest()
result={'candidate':str(bald),'candidate_sha256':sha,'gnu_a64_version':run(['aarch64-linux-gnu-ld','--version']).stdout.splitlines()[0],'reference_lld_version':run([str(lld),'--version']).stdout.strip(),'expect_fixed':a.expect_fixed,'records':records}
print(json.dumps(result,indent=2));(p/'results.json').write_text(json.dumps(result,indent=2)+'\n')
