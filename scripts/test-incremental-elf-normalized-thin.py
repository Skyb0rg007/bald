"""Normalized thin members preserve exact backing identities and native edits."""
from pathlib import Path
import argparse,json,os,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('--output',type=Path);p.add_argument('--allow-fallback',action='store_true');a=p.parse_args();binary=str(a.binary.resolve());rows=[]
targets=[('x86_64-linux-gnu','mov value(%rip),%edi\nmov $60,%eax\nsyscall',True),('i686-linux-gnu','mov value,%ebx\nmov $1,%eax\nint $0x80',True),('aarch64_be-linux-gnu','adrp x1,value\nldr w0,[x1,:lo12:value]\nmov x8,#93\nsvc #0',False),('powerpc64le-linux-gnu','.abiversion 2\nli 3,7\nli 0,1\nsc',False)]
for triple,code,native in targets:
 for nested in [False,True]:
  for flavor in ['gnu','lld']:
   with tempfile.TemporaryDirectory(prefix='bald-normalized-thin-') as tmp:
    d=Path(tmp);sub=Path('dir(parent)') if nested else Path('.');(d/sub).mkdir(exist_ok=True);member=sub/'member(7).o';archive=sub/'lib(a).a';linker=d/('ld.bfd' if flavor=='gnu' else 'ld.lld');linker.symlink_to(binary);env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1')
    def run(args,fresh=False):
     r=subprocess.run(args,cwd=d,env=dict(env,BALD_CACHE='0') if fresh else env,capture_output=True,timeout=120);assert not r.returncode,(args,r.stderr.decode());return r.stderr.decode()
    (d/'stable.s').write_text('.data\n.globl neighbor\nneighbor:.long 99\n');run(['clang','-target',triple,'-c','stable.s','-o','stable.o'])
    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=none','--no-branch-to-branch','-e','entry',str(archive),'stable.o']
    for index,generation in enumerate([0,1,2,0]):
     source=f'.text\n.globl entry\n.type entry,@function\nentry:\n{code}\n.size entry,.-entry\n.data\n.globl value\n.type value,@object\nvalue:.long {17+generation}\n.size value,4\n'
     (d/'member.s').write_text(source);run(['clang','-target',triple,'-c','member.s','-o',str(member)]);(d/archive).unlink(missing_ok=True);run(['llvm-ar','rcsDT',str(archive),str(member)])
     log=run([str(linker),*flags,'-o','out']);route='patch' if 'patch-link:' in log else 'null' if 'null-link:' in log else 'full'
     if index and not a.allow_fallback:assert route=='patch',(triple,nested,flavor,index,log)
     image=(d/'out').read_bytes();run([str(linker),*flags,'-o','fresh'],True);assert image==(d/'fresh').read_bytes(),(triple,nested,flavor,index,'fresh differs')
     if native:assert subprocess.run([str(d/'out')],cwd=d).returncode==17+generation
     assert 'null-link:' in run([str(linker),*flags,'-o','out']),(triple,nested,flavor,index,'null refused')
     rows.append(dict(triple=triple,nested=nested,flavor=flavor,generation=generation,index=index,route=route,bytes_equal=True))
if a.output:a.output.write_text(json.dumps(rows,indent=2)+'\n')
print(f'all {len(rows)} normalized thin generations passed')
