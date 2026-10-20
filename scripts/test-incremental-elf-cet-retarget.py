"""Retarget a data PC32 field while repairing unchanged CET function heads."""
from pathlib import Path
import json,os,shutil,struct,subprocess,sys,tempfile
binary=str(Path(sys.argv[1]).resolve());rows=[];wrap='--wrap-addends' in sys.argv;addends='--addends' in sys.argv or wrap;absolute='--absolute' in sys.argv;executable='--executable' in sys.argv;sparse='--sparse-targets' in sys.argv
for storage in ['object','archive','thin']:
 for threading in [False,True]:
  with tempfile.TemporaryDirectory(prefix='bald-cet-retarget-') as directory:
   d=Path(directory);(d/'scratch').mkdir()
   def run(args,fresh=False):
    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1'),capture_output=True,timeout=90)
    assert result.returncode==0,result.stderr.decode();return result.stderr.decode()
   (d/'fixed.s').write_text('''.text
.globl _start
.type _start,@function
_start:endbr64
leaq pointer(%rip),%rcx
movslq (%rcx),%rax
addq %rcx,%rax
call *%rax
movl %eax,%edi
movl $60,%eax
syscall
.size _start,.-_start
.section .text.a,"ax"
.globl a
.hidden a
.type a,@function
a:endbr64
movl $7,%eax
ret
.size a,.-a
.section .text.b,"ax"
.globl b
.hidden b
.type b,@function
b:endbr64
movl $9,%eax
ret
.size b,.-b
''')
   if sparse:
    (d/'fixed.s').write_text((d/'fixed.s').read_text()+'.section .text.raw,"ax"\n.globl raw\n.hidden raw\n.type raw,@notype\nraw:endbr64\nmovl $5,%eax\nret\n')
   if absolute:
    (d/'fixed.s').write_text((d/'fixed.s').read_text().replace('leaq pointer(%rip),%rcx\nmovslq (%rcx),%rax\naddq %rcx,%rax\n','movq pointer(%rip),%rax\n'))
   if addends:
    instruction='movq pointer(%rip),%rax\n' if absolute else 'addq %rcx,%rax\n'
    (d/'fixed.s').write_text((d/'fixed.s').read_text().replace(instruction,instruction+'subq bias(%rip),%rax\n'))
   if '--weak-targets' in sys.argv:
    source=(d/'fixed.s').read_text().replace('.globl a\n','.weak a\n').replace('.globl b\n','.weak b\n')
    (d/'fixed.s').write_text(source)
   run(['clang','-c','fixed.s','-o','fixed.o'])
   base=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start',*([] if threading else ['--no-branch-to-branch']),'fixed.o','caller.o' if storage=='object' else 'lib.a']
   def heads(image):
    values={line.split()[-1]:int(line.split()[0],16) for line in subprocess.check_output(['llvm-nm','--defined-only',str(d/'out')],text=True).splitlines() if len(line.split())==3 and line.split()[-1] in ['a','b']}
    at=struct.unpack_from('<Q',image,32)[0];size,count=struct.unpack_from('<HH',image,54);result={}
    for n in range(count):
     ph=at+n*size
     if struct.unpack_from('<I',image,ph)[0]!=1:continue
     offset,address,_,length=struct.unpack_from('<QQQQ',image,ph+8)
     for name,value in values.items():
      if address<=value and value+4<=address+length:result[name]=image[offset+value-address:offset+value-address+4].hex()
    return result
   generation=None
   targets=['raw','a','b','raw','raw','a','b','raw','a'] if sparse else ['a','b','b','a','b','a','a','b','a']
   for step,target in enumerate(targets):
    addend=[-8,4,12,0,-4,16,-16,8,0][step] if addends else 0
    if wrap:addend=[-(2**63)+1,2**63-1,-8,0,0x7fffffff00000000,-0x7fffffff00000000,0,1,-1][step]
    relocation='R_X86_64_64' if absolute else ('R_X86_64_PLT32' if addends and step%2 else 'R_X86_64_PC32')
    section='.section .text.address,"ax"' if executable else '.section .data.address,"aw"'
    field='.quad' if absolute else '.long'
    declared='.globl a,b\n'+('.globl raw\n.type raw,@notype\n' if sparse else '')
    (d/'caller.s').write_text(f'''{declared}.type a,@function
.type b,@function
{section}
.globl pointer
pointer:{field} 0
.reloc pointer,{relocation},{target}{addend:+d}
.section .data.marker,"aw"
.globl bias
bias:.quad {addend}
.quad {step}
''')
    run(['clang','-c','caller.s','-o','caller.o'])
    if storage!='object':
     if (d/'lib.a').exists():(d/'lib.a').unlink()
     run(['llvm-ar','rcsT' if storage=='thin' else 'rcs','lib.a','caller.o'])
    log=run([binary,*base,'-o','out']);run([binary,*base,'-o','scratch/full'],True)
    image=(d/'out').read_bytes();assert image==(d/'scratch/full').read_bytes(),(storage,threading,step,'fresh-full bytes differ',log)
    observed=heads(image)
    for function in ['a','b']:assert observed[function]==('f30f1efa' if function==target else '0f1f4000'),(storage,threading,step,observed)
    assert subprocess.run([str(d/'out')]).returncode==({'a':7,'b':9,'raw':5}[target])
    if step:assert 'patch-link:' in log,(storage,threading,step,log)
    assert 'null-link:' in run([binary,*base,'-o','out'])
    now=(d/'cache').read_bytes()[44:60]
    if generation is None:generation=now
    else:assert generation==now,(storage,threading,step,'full-link generation changed')
    row=dict(storage=storage,threading=threading,step=step,target=target,absolute=absolute,executable=executable,addend=addend,relocation=relocation,heads=observed,native='patch-link:' in log,log=log);rows.append(row);print(json.dumps(row),flush=True)
print(json.dumps(dict(status='data_retarget_and_unchanged_landing_pads_native_full_oracles_clear',rows=rows),indent=2))
