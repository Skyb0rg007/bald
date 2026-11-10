from pathlib import Path
import os,subprocess,json,hashlib,sys
p=Path(sys.argv[2] if len(sys.argv)>2 else '/tmp/r14-arm-tls-ie-probe');p.mkdir(exist_ok=True)
env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');bald=Path(sys.argv[1] if len(sys.argv)>1 else '/workspace/bald/target/debug/bald');(p/'ld').unlink(missing_ok=True);(p/'ld').symlink_to(bald)
gnu='/workspace/tooling/tlsdesc/usr/bin/arm-linux-gnueabihf-ld.bfd'
sdk=Path('/workspace/tooling/tlsdesc/usr/arm-linux-gnueabihf/lib');loader=sdk/'ld-linux-armhf.so.3'
sh=lambda x:hashlib.file_digest(Path(x).open('rb'),'sha256').hexdigest()
def cmd(args):
 if Path(args[0])==p/'ld':args=[args[0],'--no-fork','--threads=1',*args[1:]]
 r=subprocess.run(list(map(str,args)),cwd=p,env=env,capture_output=True)
 assert r.returncode==0,(args,r.stdout.decode(),r.stderr.decode())
 return r.stdout.decode()
(p/'main.c').write_text('__thread int I=100; extern int *get(void); void _start(void){register int r0 __asm__("r0")=*get(); register int r7 __asm__("r7")=1; __asm__ volatile("svc #0"::"r"(r0),"r"(r7):"memory"); __builtin_unreachable();}\n')
cmd(['clang','--target=armv7a-linux-gnueabihf','-mtp=cp15','-O1','-fno-pie','-ffreestanding','-fno-stack-protector','-fno-asynchronous-unwind-tables','-c','main.c','-o','main.o'])
(p/'unlisted.ld').write_text('{ get; };\n');(p/'listed.ld').write_text('{ get; I; };\n')
options={'plain':[],'unlisted':['--dynamic-list=unlisted.ld'],'listed':['--dynamic-list=listed.ld'],'data':['--dynamic-list-data'],'functions':['-Bsymbolic-functions'],'symbolic':['-Bsymbolic']}
attrs={'default':'','weak':'__attribute__((weak))','protected':'__attribute__((visibility("protected")))','hidden':'__attribute__((visibility("hidden")))','local':'static'}
rows=[]
for visibility,attr in attrs.items():
 (p/'lib.c').write_text(f'{attr} __thread int I __attribute__((tls_model("initial-exec")))=6; int *get(void){{return &I;}}\n')
 obj=visibility+'.o';cmd(['clang','--target=armv7a-linux-gnueabihf','-mtp=cp15','-O1','-fPIC','-ffreestanding','-fno-stack-protector','-fno-asynchronous-unwind-tables','-c','lib.c','-o',obj])
 for option,args in options.items():
  for label,linker in [('gnu',gnu),('bald',p/'ld')]:
   tag='-'.join([visibility,option,label]);lib='lib'+tag+'.so';exe=tag+'.exe'
   cmd([linker,'-shared','-soname',lib,'-o',lib,obj,*args])
   reloc=cmd(['llvm-readelf','-rW',lib]);tls=[l.strip()for l in reloc.splitlines()if'R_ARM_TLS_'in l]
   cmd([linker,'-E','--dynamic-linker=/lib/ld-linux-armhf.so.3','-o',exe,'main.o',lib,str(loader)])
   run=subprocess.run(['qemu-arm-static',str(loader),'--library-path',str(p)+':'+str(sdk),str(p/exe)],cwd=p,env=env,capture_output=True)
   row={'visibility':visibility,'option':option,'linker':label,'exit':run.returncode,'stderr':run.stderr.decode(),'tls_records':tls,'symbolic_tls':any(l.endswith(' I')for l in tls)};rows.append(row);print(tag,run.returncode,'symbolic',row['symbolic_tls'],flush=True)
assert all(x['exit']in[6,100]for x in rows),[r for r in rows if r['exit']not in[6,100]]
result={'baseline_binary':str(bald),'baseline_sha256':sh(bald),'reference':cmd([gnu,'--version']).splitlines()[0],'reference_sha256':sh(gnu),'loader':str(loader),'loader_sha256':sh(loader),'candidate_extra_args':['--no-fork','--threads=1'],'rayon_num_threads':'1','rows':rows}
(p/'baseline-reference.json').write_text(json.dumps(result,indent=2)+'\n')
print('ROWS',len(rows))
