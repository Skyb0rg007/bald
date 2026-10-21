"""Require proved loader repairs and preserve refusals for unproved bindings."""
from pathlib import Path
import json,os,subprocess,sys,tempfile
binary=str(Path(sys.argv[1]).resolve());rows=[];absolute='--absolute' in sys.argv
for policy in ['competing','ifunc','tls','interposable','gc','icf',*(['pie','shared-local'] if absolute else [])]:
 for storage in ['object','archive','thin']:
  with tempfile.TemporaryDirectory(prefix='bald-cet-scope-') as directory:
   d=Path(directory);(d/'scratch').mkdir()
   def run(args,fresh=False):
    return subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1'),capture_output=True,timeout=90)
   def checked(args):
    r=run(args);assert r.returncode==0,r.stderr.decode();return r
   b='b:endbr64\nmovl $9,%eax\nret\n'
   section='.section .text.b,"ax"\n';stype='@function'
   if policy=='ifunc':stype='@gnu_indirect_function';b='b:leaq implementation(%rip),%rax\nret\nimplementation:endbr64\nmovl $9,%eax\nret\n'
   if policy=='tls':section='.section .tdata.b,"awT",@progbits\n';stype='@tls_object';b='b:.long 9\n'
   source='''.text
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
'''+section+('.weak b\n' if policy=='weak' else '.globl b\n')+('' if policy=='interposable' else '.hidden b\n')+f'.type b,{stype}\n'+b+'.size b,.-b\n'
   if absolute:source=source.replace('leaq pointer(%rip),%rcx\nmovslq (%rcx),%rax\naddq %rcx,%rax\n','movq pointer(%rip),%rax\n')
   (d/'fixed.s').write_text(source);checked(['clang','-c','fixed.s','-o','fixed.o'])
   if policy=='competing':
    (d/'shadow.s').write_text('.weak b\n.set b,0\n');checked(['clang','-c','shadow.s','-o','shadow.o'])
   flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','--no-branch-to-branch','-z','rewrite-endbr','-e','_start','fixed.o','caller.o' if storage=='object' else 'lib.a',*(['shadow.o'] if policy=='competing' else []),*(['-shared','-soname','scope.so'] if policy in ['interposable','shared-local'] else []),*(['-pie'] if policy=='pie' else []),*(['--gc-sections'] if policy=='gc' else []),*(['--icf=all'] if policy=='icf' else [])]
   for step,target in enumerate(['a','b']):
    field='.quad' if absolute else '.long';relocation='R_X86_64_64' if absolute else 'R_X86_64_PC32'
    (d/'caller.s').write_text(f'.globl a,b\n.type a,@function\n.type b,{"@tls_object" if policy=="tls" else "@function"}\n.section .data.address,"aw"\n.globl pointer\n.hidden pointer\npointer:{field} 0\n.reloc pointer,{relocation},{target}\n.section .data.marker,"aw"\n.quad {step}\n')
    checked(['clang','-c','caller.s','-o','caller.o'])
    if storage!='object':
     if (d/'lib.a').exists():(d/'lib.a').unlink()
     checked(['llvm-ar','rcsT' if storage=='thin' else 'rcs','lib.a','caller.o'])
    result=run([binary,*flags,'-o','out']);full=run([binary,*flags,'-o','scratch/full'],True)
    log=result.stderr.decode()
    proved = absolute and policy in ['pie','shared-local'] and step > 0
    assert ('patch-link:' in log) == proved,(policy,storage,step,'scalar proof route differs',proved,log)
    assert result.returncode==full.returncode,(policy,storage,step,result.stderr,full.stderr)
    if not step:assert result.returncode==0,(policy,storage,result.stderr)
    if result.returncode==0:
     assert (d/'out').read_bytes()==(d/'scratch/full').read_bytes(),(policy,storage,step,'full bytes differ')
     if policy in ['weak','competing']:assert subprocess.run([str(d/'out')]).returncode==({'a':7,'b':9}[target])
    row=dict(policy=policy,storage=storage,step=step,exit=result.returncode,proved=proved,log=log);rows.append(row);print(json.dumps(row),flush=True)
print(json.dumps(dict(status='scalar_binding_scope_matches_fresh_full_resolver_semantics',rows=rows),indent=2))
