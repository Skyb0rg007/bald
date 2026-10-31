"""End-to-end PE entry and error-recovery regressions; pass the bald binary."""
import pathlib, subprocess, tempfile, struct, sys
B=pathlib.Path(sys.argv[1]).resolve()
def run(*args):
 p=subprocess.run([str(a) for a in args],capture_output=True,text=True)
 assert p.returncode==0,(args,p.stdout,p.stderr)
 return p
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp)
 for arch,emul in [('x86_64','i386pep'),('i686','i386pe')]:
  ld=d/(arch+'-w64-mingw32-ld');ld.symlink_to(B)
  src=d/'a.c';src.write_text('int dup(void){return 1;} int __stdcall DllMain(void*a,unsigned b,void*c){return 1;} int __fastcall fst(int a){return a;}')
  a=d/'a.o';run('clang','--target='+arch+'-w64-mingw32','-c',src,'-o',a)
  src.write_text('int dup(void){return 2;}');b=d/'b.o';run('clang','--target='+arch+'-w64-mingw32','-c',src,'-o',b)
  for flag in ['--dll','--shared']:
   out=d/'out.dll';result=run(ld,flag,a,b,'--noinhibit-exec','-o',out)
   assert 'duplicate symbol' in result.stderr,result.stderr
   raw=out.read_bytes();pe=struct.unpack_from('<I',raw,60)[0];entry=struct.unpack_from('<I',raw,pe+40)[0]
   assert bool(entry)==(flag=='--dll'),(arch,flag,entry)
  if arch=='i686':
   lld=d/'ld.lld';lld.symlink_to(B)
   for entry in ['DllMain','fst']:
    for flags in [[],['--shared']]:run(lld,'-m',emul,a,'-e',entry,*flags,'-o',d/'entry.exe')
print('PE entry fallback, decorated entries and duplicate recovery passed')
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp)
 ld=d/'x86_64-w64-mingw32-ld';ld.symlink_to(B)
 src=d/'exports.s';src.write_text('.def "sf@8"; .scl 2; .type 32; .endef\n.def "vf@@16"; .scl 2; .type 32; .endef\n.text\n.globl "sf@8", "vf@@16"\n"sf@8":\n"vf@@16":\nret\n')
 obj=d/'exports.o';run('clang','--target=x86_64-w64-mingw32','-c',src,'-o',obj)
 for flags in [['--kill-at'],['--add-stdcall-alias'],['--kill-at','--add-stdcall-alias']]:
  lib=d/'exports.a';dll=d/'exports.dll'
  run(ld,'--shared',obj,'--export-all-symbols',*flags,'-e0','-o',dll,'--out-implib',lib)
  nm=run('llvm-nm',lib).stdout
  assert '__imp_sf\n' in nm,nm
  if len(flags)==2:
   assert '__imp_vf\n' in nm and '__imp_vf@\n' in nm,nm
  # Exercise LLD's member-name sorting by linking a caller against the library.
  client=d/'client.c';client.write_text('extern void sf(void); void mainCRTStartup(void){sf();}')
  co=d/'client.o';run('clang','--target=x86_64-w64-mingw32','-c',client,'-o',co)
  exe=d/'client.exe'
  run('lld-link','/lldmingw','/entry:mainCRTStartup','/subsystem:console',co,lib,'/out:'+str(exe))
  imports=run('llvm-readobj','--coff-imports',exe).stdout
  assert 'Symbol: sf ' in imports,imports
print('GNU renamed import symbols and LLD import table interoperability passed')
