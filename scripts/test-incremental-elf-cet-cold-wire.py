"""Cold target/owner recording must preserve old image and root bytes exactly."""
import argparse,json,os,subprocess
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('old');p.add_argument('new');p.add_argument('--work',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.work.mkdir();rows=[]
for case,count,folded in [('small',4,False),('large',1024,False),('folded-aliases',10,True)]:
 d=a.work/case;d.mkdir();objects=[]
 def run(cmd,env=None):
  r=subprocess.run(cmd,cwd=d,env=env,capture_output=True,timeout=120);assert not r.returncode,(cmd,r.stderr.decode());return r
 def functions(prefix):
  return ''.join(f'.section .text.{prefix}{i},"ax"\n.globl {prefix}{i}\n.type {prefix}{i},@function\n{prefix}{i}:endbr64\nret\n.size {prefix}{i},.-{prefix}{i}\n' for i in range(count))
 first='a0' if folded else 'f0'
 start=f'.text\n.globl _start\n.type _start,@function\n_start:endbr64\ncall {first}\nmov $60,%eax\nxor %edi,%edi\nsyscall\n.size _start,.-_start\n.data\n.quad {first}\n'
 sources={'start':start,'a':functions('a' if folded else 'f')}
 if folded:sources['b']=functions('b')
 for name,text in sources.items():
  (d/(name+'.s')).write_text(text);run(['clang','-c',name+'.s','-o',name+'.o']);objects.append(name+'.o')
 observed={}
 for label,binary in [('old',a.old),('new',a.new)]:
  cache=d/('cache-'+label);env=dict(os.environ,BALD_CACHE=str(cache),RAYON_NUM_THREADS='1',BALD_THREADS='1',DEBUGINFOD_URLS='')
  cmd=[binary,'--no-fork','--threads=1','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start',*(['--icf=all'] if folded else []),*objects,'-o','out'];r=run(cmd,env);(d/(label+'.log')).write_bytes(r.stdout+r.stderr)
  image=(d/'out').read_bytes();(d/('out-'+label)).write_bytes(image);raw=cache.read_bytes();assert raw[:8]==b'BALDHCE\x00';root=raw[200:216];assert len(root)==16 and root!=bytes(16),(case,label,'missingcodeRoot')
  observed[label]=(image,root)
 assert observed['old'][0]==observed['new'][0],(case,'cold output bytes differ')
 assert observed['old'][1]==observed['new'][1],(case,'cold target/owner root bytes differ',observed['old'][1].hex(),observed['new'][1].hex())
 rows.append(dict(case=case,image_bytes_equal=True,code_root=observed['new'][1].hex(),code_root_equal=True))
a.output.write_text(json.dumps(rows,indent=2)+'\n');print('all three cold image/root wire comparisons pass')
