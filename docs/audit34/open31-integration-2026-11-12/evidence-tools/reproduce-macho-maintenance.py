#!/usr/bin/env python3
"""Root-only: reuse qualified binaries; no Cargo, source edits, or assertion relaxation."""
import argparse, hashlib, importlib.util, json, os, pathlib, re, shutil, struct, subprocess
p=argparse.ArgumentParser();p.add_argument('--out',required=True);p.add_argument('--baseline',default='/dev/shm/open31-integration-baseline-994-optimized-bald');p.add_argument('--candidate',default='/dev/shm/open31-integration-candidate-optimized-bald');p.add_argument('--reference',help='Pinned rust-lld, or existing ld64.lld; default uses scripts/reference_lld.py rust_lld()');p.add_argument('--clang',default='clang');p.add_argument('--objdump',default='llvm-objdump');a=p.parse_args()
root=pathlib.Path('/workspace/bald');out=pathlib.Path(a.out).absolute();out.mkdir(parents=True,exist_ok=False)
sha=lambda x:hashlib.sha256(pathlib.Path(x).read_bytes()).hexdigest()
report={'status':'running','commands':[],'binaries':{},'cases':{}}
def save(): (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
def run(tag,cmd):
 r=subprocess.run([str(x)for x in cmd],cwd=out,capture_output=True,timeout=90)
 so=out/(tag+'.stdout');se=out/(tag+'.stderr');so.write_bytes(r.stdout);se.write_bytes(r.stderr)
 row=dict(command=[str(x)for x in cmd],returncode=r.returncode,stdout=str(so),stderr=str(se),stdout_sha256=sha(so),stderr_sha256=sha(se));report['commands'].append(row);save();return r,row
save()
try:
 reference=pathlib.Path(a.reference).resolve(strict=True) if a.reference else None
 if reference is None:
  spec=importlib.util.spec_from_file_location('reference_lld',root/'scripts/reference_lld.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);reference=module.rust_lld().resolve(strict=True)
 ref=out/'ld64.lld';ref.symlink_to(reference)
 tools={'baseline':pathlib.Path(a.baseline).resolve(strict=True),'candidate':pathlib.Path(a.candidate).resolve(strict=True),'reference':ref}
 for name,path in tools.items():report['binaries'][name]={'path':str(path),'resolved':str(path.resolve()),'sha256':sha(path)}
 version,_=run('reference-version',[ref,'--version']);assert version.returncode==0 and re.search(rb'LLD 23\.',version.stdout+version.stderr),'Genuine LLD23 required; retain version receipt.'
 (out/'user.s').write_text('.data\n.globl _ptr\n_ptr: .quad _foo\n')
 compiled,_=run('compile-user',[a.clang,'-target','arm64-apple-macos11','-O0','-c',out/'user.s','-o',out/'user.o']);assert compiled.returncode==0
 def stub(install,symbols,dependencies=''):
  return f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: {install}\n{dependencies}exports:\n  - targets: [ arm64-macos ]\n    symbols: [ {symbols} ]\n...\n'
 common=['-arch','arm64','-platform_version','macos','11','11','-dylib','-no_fixup_chains']
 for variant,install in [('private','/private/child.dylib'),('public','/usr/lib/libchild.dylib')]:
  case=out/variant;case.mkdir();child=case/'child.tbd';rootstub=case/'root.tbd';ct=stub(install,'_foo');child.write_text(ct);rootstub.write_text(stub('/private/root.dylib','_root',f'reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ {install} ]\n')+ct)
  report['cases'][variant]={}
  for name,tool in tools.items():
   image=case/name;result,row=run(variant+'-'+name,[tool,*(['--no-fork']if name!='reference'else[]),*common,'-o',image,out/'user.o',rootstub,child]);entry={'link':row}
   if result.returncode==0:
    binds,brow=run(variant+'-'+name+'-bind',[a.objdump,'--macho','--bind',image]);assert binds.returncode==0
    entry.update(bind=brow,binding_lines=[s for s in binds.stdout.decode(errors='replace').splitlines()if '_foo'in s])
   report['cases'][variant][name]=entry;save()
 # Exact malformed string-table fixture, plus identity-only repair control.
 # Header + LC_SYMTAB, one external N_SECT definition, leading-space string table.
 def dylib(identity):
  strings=b' \0_export\0';idcmd=struct.pack('<6I',0xd,32,24,0,0x10000,0x10000)+b'fixture\0' if identity else b''
  size=24+len(idcmd);symoff=32+size
  return struct.pack('<8I',0xfeedfacf,0x100000c,0,6,1+bool(idcmd),size,0,0)+idcmd+struct.pack('<6I',2,24,symoff,1,symoff+16,len(strings))+struct.pack('<IBBHQ',2,0xf,1,0,0)+strings
 (out/'export-user.s').write_text('.data\n.globl _ptr\n_ptr: .quad _export\n')
 compiled,_=run('compile-export-user',[a.clang,'-target','arm64-apple-macos11','-O0','-c',out/'export-user.s','-o',out/'export-user.o']);assert compiled.returncode==0
 for variant,identity in [('missing-id',False),('valid-id-control',True)]:
  fixture=out/(variant+'.dylib');fixture.write_bytes(dylib(identity));report['cases'][variant]={'fixture':str(fixture),'fixture_sha256':sha(fixture)}
  for name,tool in tools.items():
   result,row=run(variant+'-'+name,[tool,*(['--no-fork']if name!='reference'else[]),*common,'-o',out/(variant+'-'+name+'.dylib'),out/'export-user.o',fixture]);report['cases'][variant][name]=row;save()
 for name,old in report['binaries'].items():assert sha(old['resolved'])==old['sha256'],'Protected input binary changed: '+name
 report['status']='completed-observations-only';report['classification_policy']='Compare exact baseline/candidate/reference raw outputs. No expected binding is altered and no rejected fixture is accepted. Public variant changes only child install/reexport identity; identity control retains leading non-NUL string table byte.'
except BaseException as e:
 report['status']='failed';report['error']=repr(e);raise
finally:save()
print(out/'report.json')
