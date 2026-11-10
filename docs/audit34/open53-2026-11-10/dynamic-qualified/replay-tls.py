from pathlib import Path
import subprocess as S,json,os,sys,hashlib
out=Path(sys.argv[1]);out.mkdir(exist_ok=True)
binary=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
env=dict(os.environ,BALD_CACHE='0',LD_LIBRARY_PATH=str(out)+':'+os.environ.get('LD_LIBRARY_PATH',''))
rows=[]
def run(cmd):
 p=S.run(list(map(str,cmd)),cwd=out,env=env,capture_output=True,text=True,timeout=120)
 return dict(command=list(map(str,cmd)),status=p.returncode,stdout=p.stdout,stderr=p.stderr)
def need(cmd):
 r=run(cmd);assert r['status']==0,r;return r
sources={
 'native-tls.s':'.text\n.globl _start\n_start: ret\n.section .tdata,"awT",@progbits\n.globl tl\n.type tl,@tls_object\ntl: .long 7\n',
 'native-tls-weak.s':'.text\n.globl _start\n_start: ret\n.section .tdata,"awT",@progbits\n.weak tl\n.type tl,@tls_object\ntl: .long 7\n',
 'native-used-notype.s':'.text\n.globl consume\nconsume: movabs $tl,%rax\nret\n',
 'native-used-object.s':'.text\n.globl consume\nconsume: movabs $tl,%rax\nret\n.type tl,@object\n',
 'native-unused-notype.s':'.globl tl\n',
 'plain.s':'.data\n.globl tl\ntl: .long 9\n',
 'ir-a.c':'#include <stdio.h>\n__thread int tl=362; int bump(void); int main(void){printf("%d %d\\n",bump(),tl);return 0;}\n',
 'ir-b.c':'extern __thread int tl; int bump(void){return ++tl;}\n',
}
for n,s in sources.items():
 (out/n).write_text(s)
 if n.endswith('.s'):need(['as',n,'-o',n[:-2]+'.o'])
 else:need(['clang','-O2','-flto','-c',n,'-o',n[:-2]+'.o'])
need(['/usr/bin/ld','-shared','plain.o','-o','plain.so'])
refdir=out/'reference-bin';refdir.mkdir(exist_ok=True)
for n in ['ld','ld.bfd']:
 p=refdir/n;p.unlink(missing_ok=True);p.symlink_to('/usr/bin/ld')
linkers=[('GNU244',refdir)]
if binary:
 cdir=out/'candidate-bin';cdir.mkdir(exist_ok=True)
 for n in ['ld','ld.bfd']:
  p=cdir/n;p.unlink(missing_ok=True);p.symlink_to(binary)
 linkers.append(('candidate',cdir))
cases=[]
for native in ['native-used-notype.o','native-used-object.o','native-unused-notype.o']:
 for before in [False,True]:
  inputs=[native,'native-tls.o'] if before else ['native-tls.o',native]
  cases.append((native+('-first' if before else '-last'),False,inputs))
for tls in ['native-tls.o','native-tls-weak.o']:
 for before in [False,True]:cases.append((tls+'-dso'+('-first' if before else '-last'),False,['plain.so',tls] if before else [tls,'plain.so']))
cases.append(('IR-partitions-only',True,['ir-a.o','ir-b.o']))
for extra in ['native-used-notype.o','native-used-object.o','native-unused-notype.o','plain.so']:
 for before in [False,True]:cases.append(('IR-'+extra+('-first' if before else '-last'),True,[extra,'ir-a.o','ir-b.o'] if before else ['ir-a.o','ir-b.o',extra]))
for name,ir,inputs in cases:
 pair={}
 for label,bindir in linkers:
  image=out/(name+'-'+label)
  if ir:cmd=['clang','-B'+str(bindir)+'/', '-flto','-fuse-ld=bfd','-Wl,-plugin-opt,lto-partitions=3',*inputs,'-o',image]
  else:cmd=[bindir/'ld',*inputs,'-o',image]
  r=run(cmd);r.update(case=name,kind=label,IR=ir)
  if r['status']==0 and ir:r['runtime']=run([image])
  pair[label]=r;rows.append(r)
 (out/'results.json').write_text(json.dumps(dict(binary=str(binary) if binary else None,binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest() if binary else None,cases=rows),indent=2)+'\n')
 print(name,{k:r['status'] for k,r in pair.items()},flush=True)
