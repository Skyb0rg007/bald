import os, pathlib, re, subprocess, json
ROOT=pathlib.Path(os.environ.get('BALD_PPC_WORK','/workspace/scratch/round17-ppc'));ROOT.mkdir(parents=True,exist_ok=True)
BAS=pathlib.Path(os.environ.get('BALD_PPC_BASELINE','/workspace/scratch/round17-baseline-4864'))
CROSS=pathlib.Path('/workspace/.bald-tools/cross/usr/bin')
LDLIB=os.environ.copy();LDLIB['BALD_CACHE']='0'

def run(args,cwd=None):
 p=subprocess.run([str(x) for x in args],cwd=cwd,env=LDLIB,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if p.returncode:raise AssertionError(f'command {args} failed ({p.returncode}): {p.stderr}')
 return p.stdout

def protected(path):
 ph=run(['readelf','-lW',path]);sh=run(['readelf','-SW',path])
 rr=[x.split() for x in ph.splitlines() if x.strip().startswith('GNU_RELRO')]
 if not rr:return False
 r=rr[0];start=int(r[2],16);end=start+int(r[5],16)
 for line in sh.splitlines():
  xs=line.split()
  if '.w' in xs:
   i=xs.index('.w');addr=int(xs[i+2],16);size=int(xs[i+4],16);break
 else:raise AssertionError(f'missing .w in {path}')
 for page in [0x1000,0x10000]:
  lo=start&~(page-1);hi=end&~(page-1)
  if addr<hi and addr+size>lo:return True
 return False

scripts={
 'before-plt':'SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT BEFORE .plt;\n',
 'after-plt':'SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .plt;\n',
 'before-tocbss':'SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT BEFORE .tocbss;\n',
 'after-tocbss':'SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .tocbss;\n',
 'before-data-align':'SECTIONS { .w : { . = ALIGN(16); KEEP(*(.wtab)) } } INSERT BEFORE .data;\n',
 'after-toc-align':'SECTIONS { .w : { . = ALIGN(16); KEEP(*(.wtab)) } } INSERT AFTER .toc;\n',
}
base='''\n.section .data.rel.ro,"aw"\n.quad 1\n.section .wtab,"aw"\n.globl wtab\nwtab: .quad 1,2\n.data\n.quad 5\n.section .tocbss,"aw",@nobits\n.balign 8\n.zero 8\n.section .tdata,"awT",@progbits\n.balign 8\n.quad 41\n.section .tbss,"awT",@nobits\n.balign 8\n.zero 8\n'''
records=[]
sides=os.environ.get('BALD_PPC_SIDES','gnu,baseline,latest').split(',')
for label,triple,abi,refname in [('le-v2','powerpc64le-linux-gnu',2,'powerpc64le-linux-gnu-ld'),('be-v2','powerpc64-linux-gnu',2,'powerpc64-linux-gnu-ld'),('be-v1','powerpc64-linux-gnu',1,'powerpc64-linux-gnu-ld')]:
 d=ROOT/label;d.mkdir(exist_ok=True)
 ref=CROSS/refname
 for n,s in [('plain',f'.abiversion {abi}\n.text\n.globl _start\n_start: blr\n'+base),('call',f'.abiversion {abi}\n.text\n.globl _start\n_start: bl f\n nop\n blr\n'+base),('lib',f'.abiversion {abi}\n.text\n.globl f\n.type f,@function\nf: blr\n')]:
  (d/f'{n}.s').write_text(s);run(['llvm-mc','-filetype=obj','-triple',triple,d/f'{n}.s','-o',d/f'{n}.o'])
 run([ref,'-shared',d/'lib.o','-soname','libf.so','-o',d/'libf.so'])
 b=d/'bin';b.mkdir(exist_ok=True)
 for side,target in [('baseline',BAS),('latest',pathlib.Path(os.environ.get('BALD_PPC_LATEST','/workspace/bald/target/debug/bald')))]:
  p=b/side
  p.mkdir(exist_ok=True)
  link=p/'ld'
  if link.is_symlink():link.unlink()
  elif link.exists():raise AssertionError(f'refusing to replace {link}')
  link.symlink_to(target)
 for script,text in scripts.items():(d/f'{script}.ld').write_text(text)
 for mode in ['static','pie','shared','nonpie']:
  opts={'static':['-static',d/'plain.o'],'pie':['-pie',d/'call.o',d/'libf.so'],'shared':['-shared',d/'call.o'],'nonpie':[d/'call.o',d/'libf.so']}[mode]
  for binding in ['lazy','now']:
   for script in scripts:
    key=f'{label}/{mode}/{binding}/{script}'
    protections={}
    for side,ld in [('gnu',ref),('baseline',b/'baseline'/'ld'),('latest',b/'latest'/'ld')]:
     if side not in sides:continue
     out=d/f'{side}.out';run([ld,*opts,'-z',binding,'-T',d/f'{script}.ld','-o',out])
     protections[side]=protected(out)
     if not protections.get('gnu',False):assert not protections[side],f'{key} {side} .w protected while GNU writable'
    records.append({'case':key,'protected':protections})
 print(f'{label}: 48 cases, all GNU-writable cases preserved',flush=True)
(ROOT/'matrix.json').write_text(json.dumps({'baseline':str(BAS),'candidate_scope':os.environ.get('BALD_PPC_SOURCE','pending'),'sides':sides,'cases':records,'count':len(records)},indent=2)+'\n')
valid=sum(not r['protected'].get('gnu',False) for r in records)
print(f'PASS: {valid} GNU-writable cases; {len(records)-valid} reference-protected contrasts; {len(records)*len(sides)} links; no missing tools',flush=True)
