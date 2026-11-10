from pathlib import Path
import subprocess,os,json,sys,hashlib
root=Path(sys.argv[2]).resolve();root.mkdir(exist_ok=False)
candidate=Path(sys.argv[1]).resolve();candidate_start_sha=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();(root/'ld').symlink_to(candidate)
reference_lld='/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld'
env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');rows=[]
def run(args):
 args=list(args)
 if str(args[0])==str(root/'ld'):args=args[:1]+['--no-fork','--threads=1']+args[1:]
 p=subprocess.run(list(map(str,args)),cwd=root,env=env,capture_output=True);assert p.returncode==0,(args,p.returncode,p.stderr.decode());return p
source='static int impl(void){return 7;} static void *res(void){return (void*)impl;} VIS int g(void)__attribute__((ifunc("res"))); void *lib_word=(void*)g; void *lib_addr(void){void *x=(void*)g; __asm__ volatile(""::"r"(x));return x;}\n'
for machine,target in [('ppc32','powerpc-linux-gnu'),('sparc64','sparc64-linux-gnu')]:
 for visibility,attr in [('default',''),('protected','__attribute__((visibility("protected")))'),('hidden','__attribute__((visibility("hidden")))')]:
  filename=machine+'-'+visibility; (root/(filename+'.c')).write_text(source.replace('VIS',attr));run(['clang','--target='+target,'-O1','-fPIC','-ffreestanding','-fno-asynchronous-unwind-tables','-fno-stack-protector','-c',filename+'.c','-o',filename+'.o'])
  (root/'list').write_text('{ other; };\n');(root/'included').write_text('{ g; };\n')
  for policy,args in [('plain',[]),('full',['-Bsymbolic']),('functions',['-Bsymbolic-functions']),('list-excluded',['--dynamic-list=list']),('list-included',['--dynamic-list=included'])]:
   for implementation,ld in [('GNU','/workspace/.bald-tools/cross-binutils-2.44/usr/bin/'+target.rsplit('-linux',1)[0]+'-linux-gnu-ld.bfd'),('LLD',reference_lld),('candidate',root/'ld')]:
    image='-'.join([filename,policy,implementation])+'.so'
    linked=subprocess.run(list(map(str,[ld,*(['--no-fork','--threads=1']if implementation=='candidate'else[]),'-shared','-soname',image,filename+'.o',*args,'-o',image])),cwd=root,env=env,capture_output=True)
    if linked.returncode:
     assert implementation=='LLD' and machine=='sparc64',(image,linked.stderr)
     rows.append(dict(machine=machine,visibility=visibility,policy=policy,implementation=implementation,image=image,reference_backend_refusal=linked.stderr.decode()));continue
    syms=run(['llvm-readelf','--dyn-syms','-W',image]).stdout.decode();rels=run(['llvm-readelf','-rW',image]).stdout.decode();g=next((x.split()for x in syms.splitlines()if x.split()[-1:]==['g']),None);word=next(x.split()for x in syms.splitlines()if x.split()[-1:]==['lib_word']);offset=int(word[1],16);rel=next((x.strip()for x in rels.splitlines()if x.split()and x.split()[0].lower()==f'{offset:0{8 if machine=="ppc32" else 16}x}'),None)
    rows.append(dict(machine=machine,visibility=visibility,policy=policy,implementation=implementation,image=image,kind=g[3]if g else None,g_value=g[1]if g else None,word_reloc=rel,relocations=rels))
# Real SPARC loader runtime, candidate/reference libraries with identical GNU-linked main.
(root/'main.c').write_text('extern int g(void);extern void *lib_word;extern void *lib_addr(void);int run(void){void *volatile x=(void*)g;return (x!=lib_word)|((x!=lib_addr())<<1)|((g()!=7)<<2)|((((int(*)(void))lib_word)()!=7)<<3)|((((int(*)(void))lib_addr())()!=7)<<4);}\n')
(root/'start.s').write_text('.text\n.globl _start\n_start:\n save %sp,-176,%sp\n call run\n nop\n mov %o0,%l0\n mov 1,%g1\n mov %l0,%o0\n ta 0x6d\n nop\n')
(root/'preload.c').write_text('int g(void){return 99;}\n')
run(['clang','--target=sparc64-linux-gnu','-O1','-fPIC','-ffreestanding','-fno-asynchronous-unwind-tables','-fno-stack-protector','-c','preload.c','-o','preload.o'])
run(['clang','--target=sparc64-linux-gnu','-O1','-fPIE','-ffreestanding','-fno-asynchronous-unwind-tables','-fno-stack-protector','-c','main.c','-o','main.o']);run(['llvm-mc','-triple=sparcv9-linux-gnu','-filetype=obj','start.s','-o','start.o'])
gnuld='/workspace/.bald-tools/cross-binutils-2.44/usr/bin/sparc64-linux-gnu-ld.bfd';loader='/workspace/tooling/open53-dso-runtime/usr/sparc64-linux-gnu/lib64/ld-linux.so.2'
run([gnuld,'-shared','preload.o','-o','preload.so'])
for row in rows:
 if row['machine']!='sparc64' or row['visibility']=='hidden' or 'reference_backend_refusal'in row:continue
 image=row['image'];exe=image+'.exe';run([gnuld,'-pie','-dynamic-linker','/lib64/ld-linux.so.2','start.o','main.o',image,'-rpath',str(root),'-o',exe]);p=subprocess.run(['qemu-sparc64-static',loader,'--library-path',str(root),str(root/exe)],cwd=root,env=env,capture_output=True);row.update(exit=p.returncode,runtime_stderr=p.stderr.decode());pre=subprocess.run(['qemu-sparc64-static',loader,'--library-path',str(root),'--preload',str(root/'preload.so'),str(root/exe)],cwd=root,env=env,capture_output=True);row.update(preload_exit=pre.returncode,preload_stderr=pre.stderr.decode())
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==candidate_start_sha
(root/'results.json').write_text(json.dumps({'candidate':str(candidate),'candidate_sha256':hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest(),'rows':rows},indent=2)+'\n')
print('linked',len(rows),'runtime',sum('exit'in r for r in rows),'runtimefails',[(r['visibility'],r['policy'],r['implementation'],r['exit'])for r in rows if r.get('exit',0)!=0])
