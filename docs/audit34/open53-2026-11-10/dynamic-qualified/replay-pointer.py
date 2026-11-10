from pathlib import Path as P
import os,sys,json,subprocess as S,hashlib
binary=P(sys.argv[1]).resolve();out=P(sys.argv[2]);out.mkdir(exist_ok=True);env=dict(os.environ);loader=env['BALD_TEST_I386_LOADER'];qemu=env['BALD_TEST_I386_EMULATOR'];lld='/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld'
for name in ['ld','ld.lld']:
 p=out/name;p.unlink(missing_ok=True);p.symlink_to(binary)
def run(args,cwd=out,extra=None):
 p=S.run(list(map(str,args)),cwd=cwd,env={**env,**(extra or {})},capture_output=True,text=True);return {'status':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
def need(args,cwd=out):
 r=run(args,cwd);assert r['status']==0,(args,r);return r['stdout']
rows=[];checks=[]
for protected in [False,True]:
 d=out/('protected' if protected else 'public');d.mkdir(exist_ok=True)
 (d/'lib.s').write_text('.text\n.globl f\n.type f,@function\nf:mov $1,%eax\nret\n.size f,.-f\n'+('.protected f\n' if protected else ''))
 need(['as','--32',d/'lib.s','-o',d/'lib.o']);need(['/usr/bin/ld','-m','elf_i386','-shared','-soname','libf.so',d/'lib.o','-o',d/'libf.so'])
 forms=[('dataonly','',False),('plt32','call f@PLT\n',False),('pc32','call 1f\n1:pop %ecx\nlea f-1b(%ecx),%ecx\n',True),('pc32call','call f\n',False)]
 for mode in ['-no-pie','-pie']:
  for form,code,compare in forms:
   for add in ([0,7,-4,0x80000000] if compare else [0]):
    n=form+mode+'-'+str(add);(d/(n+'.s')).write_text('.text\n.globl _start\n_start:\n'+code.replace('f-1b','f-1b+'+str(add))+'mov v,%eax\nmov $1,%ebx\n'+('cmp %ecx,%eax\njne 2f\nmov $42,%ebx\n2:\n' if compare else '')+'mov $1,%eax\nint $0x80\n.data\nv:.long f+'+str(add)+'\n')
    need(['as','--32',d/(n+'.s'),'-o',d/(n+'.o')]);pair={}
    for kind,tool in [('candidate-gnu',out/'ld'),('GNU244','/usr/bin/ld'),('candidate-lld',out/'ld.lld'),('LLD23',lld)]:
     image=d/(n+'-'+kind);r=run([tool,'-m','elf_i386',mode,'-z','notext','--dynamic-linker',loader,d/(n+'.o'),d/'libf.so','-o',image]);r.update(protected=protected,mode=mode,form=form,addend=add,kind=kind)
     if r['status']==0:
      r['relocations']=need(['readelf','-rW',image]);r['dynsym']=need(['readelf','--dyn-syms','-W',image]);r['f_dynsym_zero']=any(l.split()[-1:]==['f'] and l.split()[1]=='00000000' for l in r['dynsym'].splitlines())
      r['function_word_symbolic']=any('R_386_32 ' in l and l.split()[-1:] == ['f'] for l in r['relocations'].splitlines())
      if compare:r['runtime']=run([qemu,image],extra={'LD_LIBRARY_PATH':str(d)})
     rows.append(r);pair[kind]=r
    for personality,ref in [('candidate-gnu','GNU244'),('candidate-lld','LLD23')]:
     a,b=pair[personality],pair[ref];good=a['status']==b['status']==0
     if good:good=a['function_word_symbolic']==b['function_word_symbolic'] and a['f_dynsym_zero']==b['f_dynsym_zero']
     if compare and good:good=a['runtime']['status']==b['runtime']['status']==42
     checks.append({'check':str(protected)+' '+n+' '+personality,'pass':good})
report={'binary':str(binary),'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'checks':checks,'records':rows,'limits':'Only function-word symbolic-vs-static policy and dynsym publication compared; image layouts may differ. Protected/public, PIE/nonPIE, PC32/PLT32/data-only and wrapping addends covered. Runtime checks compare addresses without dereferencing adjusted pointers.'}
(out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':sum(x['pass'] for x in checks),'total':len(checks),'failures':[x for x in checks if not x['pass']]},indent=2))
