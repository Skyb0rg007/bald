import pathlib, subprocess, os
R=pathlib.Path(os.environ.get('BALD_PPC_WORK','/workspace/scratch/round17-ppc'))
sides=os.environ.get('BALD_PPC_RUNTIME_SIDES','gnu,baseline').split(',')
labels=os.environ.get('BALD_PPC_RUNTIME_ABIS','le-v2,be-v1').split(',')
count=0
env=os.environ.copy();env['BALD_CACHE']='0'
def run(args):
 p=subprocess.run([str(x) for x in args],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if p.returncode:raise AssertionError(f'{args}: rc{p.returncode} {p.stderr}')
 return p
for label,triple,abi,ref,emu,sysroot,interp in [
 ('le-v2','powerpc64le-linux-gnu',2,'powerpc64le-linux-gnu-ld','qemu-ppc64le-static','powerpc64le-linux-gnu','/lib/ld64.so.2'),
 ('be-v1','powerpc64-linux-gnu',1,'powerpc64-linux-gnu-ld','qemu-ppc64-static','powerpc64-linux-gnu','/lib/ld64.so.1')]:
 if label not in labels:continue
 d=R/label
 src=f'.abiversion {abi}\n'+'''\n.text
.globl _start
_start:
 bcl 20,31,.Lpc
.Lpc:
 mflr 9
 addis 9,9,(wtab-.Lpc)@ha
 addi 9,9,(wtab-.Lpc)@l
 li 10,13
 std 10,0(9)
 ld 3,0(9)
 li 0,1
 sc
unused:
 bl f
 nop
 blr
.section .data.rel.ro,"aw"
.quad 1
.section .wtab,"aw"
.globl wtab
wtab: .quad 1,2
.data
.quad 5
.section .tocbss,"aw",@nobits
.balign 8
.zero 8
.section .tdata,"awT",@progbits
.balign 8
.quad 41
.section .tbss,"awT",@nobits
.balign 8
.zero 8
'''
 if abi == 1:
  src=src.replace('.globl _start\n_start:', '.section .opd,"aw"\n.balign 8\n.globl _start\n_start: .quad .Lentry,.TOC.@tocbase,0\n.text\n.Lentry:')
 (d/'runtime.s').write_text(src)
 run(['llvm-mc','-filetype=obj','-triple',triple,d/'runtime.s','-o',d/'runtime.o'])
 for mode in ['pie','nonpie']:
  for binding in ['lazy','now']:
   for anchor in ['before-plt','after-plt','before-tocbss','after-tocbss','before-data-align','after-toc-align']:
    if anchor in ['before-plt','after-plt'] and binding=='now':continue
    for side,ld in [('gnu',pathlib.Path('/workspace/.bald-tools/cross/usr/bin')/ref),('baseline',d/'bin/baseline/ld'),('latest',d/'bin/latest/ld')]:
     if side not in sides:continue
     out=d/'runtime.out';opts=['-pie'] if mode=='pie' else []
     run([ld,*opts,d/'runtime.o',d/'libf.so','-dynamic-linker',interp,'-rpath',d,'-z',binding,'-T',d/f'{anchor}.ld','-o',out])
     p=subprocess.run([emu,'-L',f'/workspace/.bald-tools/cross/usr/{sysroot}',str(out)],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
     count+=1
     assert p.returncode==13,f'{label}/{mode}/{binding}/{anchor}/{side}: exit{p.returncode} {p.stderr}'
 print(f'{label}: 20 dynamic writer cases with {sides}, all exit13',flush=True)
print(f'PASS {count} PPC dynamic writer executions, no missing tools',flush=True)
