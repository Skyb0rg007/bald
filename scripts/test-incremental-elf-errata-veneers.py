"""Grow authenticated A53 pools beside unchanged range-extension veneers."""
from pathlib import Path
import argparse,json,os,subprocess,tempfile
parser=argparse.ArgumentParser()
parser.add_argument('binary',type=Path);parser.add_argument('--output',type=Path)
config=parser.parse_args();binary=str(config.binary.resolve());rows=[]
for triple in ['aarch64-linux-gnu','aarch64_be-linux-gnu']:
 for cet in [False,True]:
  with tempfile.TemporaryDirectory(prefix='bald-a53-owned-veneer-') as tmp:
   d=Path(tmp);(d/'scratch').mkdir();env=dict(os.environ,BALD_CACHE=str(d/'cache'),BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE='416',RAYON_NUM_THREADS='1',BALD_THREADS='1')
   def run(args,fresh=False):
    r=subprocess.run(args,cwd=d,env=dict(env,BALD_CACHE='0') if fresh else env,capture_output=True,timeout=90)
    assert r.returncode==0,r.stderr.decode();return r.stderr.decode()
   args=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','--fix-cortex-a53-835769','-e','_start','input.o']+(['-z','rewrite-endbr'] if cet else [])
   for step,(nops,value) in enumerate([(9,1),(9,2),(10,3),(8,4),(8,4)]):
    asm='.section .text.first,"ax"\n.globl first\n.type first,%function\nfirst:\n.rept 51\nnop\n.endr\nret\n.size first,.-first\n.section .text.mid,"ax"\n.rept 51\nnop\n.endr\nret\n.section .text.start,"ax"\n.globl _start\n.type _start,%function\n_start:\n'+('bti c\n' if cet else 'nop\n')+f'bl first\nmov x2,#6\nmov x3,#7\nmov x4,#1\nldr x0,[x1]\nmadd x0,x2,x3,x4\n.rept {nops}\nnop\n.endr\nmov w0,#{value}\nret\n.size _start,.-_start\n'
    (d/'input.s').write_text(asm);run(['clang','-target',triple,'-c','input.s','-o','input.o']);log=run([binary,*args,'-o','out']);phase='null-link:' if step==4 else 'patch-link:'
    if step:assert phase in log,(triple,cet,step,log)
    run([binary,*args,'-o','scratch/fresh'],True)
    out=(d/'out').read_bytes();assert out==(d/'scratch/fresh').read_bytes(),(triple,cet,step,'fresh bytes differ')
    assert b'\x00\x02\x1f\xd6' in out,(triple,cet,step,'range veneer not exercised')
    rows.append(dict(triple=triple,cet=cet,step=step,phase='cold' if not step else phase,bytes_equal=True,veneer_present=True,log=log))
if config.output:config.output.write_text(json.dumps(rows,indent=2)+'\n')
print('all20 owned-pool/growth/veneer/CET/null/fresh-image generations passed')
