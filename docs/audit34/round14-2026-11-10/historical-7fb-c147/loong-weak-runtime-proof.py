import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
P=argparse.ArgumentParser();P.add_argument('--candidate');P.add_argument('--out',required=True);A=P.parse_args()
W=Path(tempfile.mkdtemp(prefix='r14-loong-weak-'));ENV=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');ENV['LD_LIBRARY_PATH']='/workspace/tooling/open53-dso-runtime/usr/lib/x86_64-linux-gnu:'+ENV.get('LD_LIBRARY_PATH','')
GNU='/workspace/tooling/open53-dso-runtime/usr/bin/loongarch64-linux-gnu-ld.bfd';AS='/workspace/tooling/open53-dso-runtime/usr/bin/loongarch64-linux-gnu-as';LLD='/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld';BASE='/tmp/round14-optimized-baseline-80b813-bald';LOADER='/workspace/tooling/open53-dso-runtime/usr/loongarch64-linux-gnu/lib/ld-linux-loongarch-lp64d.so.1'
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
candidate_sha_before=sha(A.candidate)if A.candidate else None
def run(cmd,good=True):
 r=subprocess.run(list(map(str,cmd)),cwd=W,env=ENV,capture_output=True,text=True)
 if good:assert r.returncode==0,(cmd,r.returncode,r.stdout,r.stderr)
 return r
sources={}
def asm(name,text):
 p=W/(name+'.s');p.write_text(text);sources[name+'.s']=text;run([AS,p,'-o',p.with_suffix('.o')]);return p.with_suffix('.o')
start=asm('start','.text\n.globl _start\n_start:\n or $a0,$zero,$zero\n bl get\n ld.w $a0,$a0,0\n li.w $a7,93\n syscall 0\n')
getbody='.text\n.globl get\n.type get,@function\nget:\n addi.d $sp,$sp,-16\n st.d $ra,$sp,8\n la.tls.desc $a0,U\n add.d $a0,$a0,$tp\n ld.d $ra,$sp,8\n addi.d $sp,$sp,16\n ret\n'
tls='.section .tdata,"awT",@progbits\n.globl U\n.type U,@tls_object\nU: .word 42\n.size U,4\n'
getweak=asm('get-weak',getbody+'.weak U\n.type U,@tls_object\n');getstrong=asm('get-strong',getbody+'.globl U\n.type U,@tls_object\n');getlocal=asm('get-local',getbody+tls)
dummy=asm('dummy','.data\n.globl dummy\ndummy: .word 0\n');define=asm('define',tls)
run([GNU,'-shared','-soname','libd.so',dummy,'-o','libdummy.so']);run([GNU,'-shared','-soname','libd.so',define,'-o','libd.so'])
linkers={'GNU':GNU,'LLD':LLD}
for label,binary in [('baseline',BASE)]+([('candidate',A.candidate)]if A.candidate else[]):
 d=W/label;d.mkdir()
 for persona in ['ld','ld.lld']:(d/persona).symlink_to(binary)
 for persona in ['ld','ld.lld']:linkers[label+'-'+persona]=str(d/persona)
rows=[]
for binding,obj,linkedlib in [('weak',getweak,'libdummy.so'),('imported',getstrong,'libd.so'),('local',getlocal,'libdummy.so')]:
 for mode in ['-pie','-no-pie']:
  for relax in [True,False]:
   for label,linker in linkers.items():
    image=W/(binding+'-'+mode+'-'+str(relax)+'-'+label);cmd=[linker,*(['--no-fork','--threads=1']if label.startswith(('baseline','candidate'))else['--threads=1']if label=='LLD'else[]),mode,*([]if relax else['--no-relax']),'--dynamic-linker=/lib64/ld-linux-loongarch-lp64d.so.1',start,obj,linkedlib,'-o',image];run(cmd)
    dynamic=run(['llvm-readelf','-rW',image]).stdout;text=run(['llvm-objdump','-d','--no-show-raw-insn',image]).stdout
    p=run(['qemu-loongarch64-static',LOADER,'--library-path',W,image],False)
    expected=-11 if label.startswith('baseline')and binding=='weak'and relax else 42
    assert p.returncode==expected,(binding,mode,relax,label,p.returncode,expected,p.stderr,text,dynamic)
    rows.append(dict(binding=binding,mode=mode,relax=relax,linker=label,exit=p.returncode,expected_exit=expected,dynamic_relocations=dynamic,disassembly=text,image_sha256=sha(image),argv=list(map(str,cmd))))
assert not A.candidate or sha(A.candidate)==candidate_sha_before, 'candidate executable changed during proof'
report={'status':'passed','work':str(W),'candidate':A.candidate,'candidate_sha256':candidate_sha_before,'candidate_sha_stable':True,'baseline':BASE,'baseline_sha256':sha(BASE),'sources':sources,'tool_versions':{p:run([p,'--version']).stdout.splitlines()[0]for p in[GNU,LLD,AS]},'rows':rows,'runtime_checks':len(rows),'process_policy':'Bald --no-fork --threads=1; LLD --threads=1; RAYON_NUM_THREADS=1. Fixture bytes and functional assertions unchanged.', 'scope':'Actual GNU2.44/LLD23 and both bald personalities; weak TLS newly supplied by runtime replacement library, imported and locally defined controls, PIE/nonPIE, relaxation on/off. glibc2.41 runtime supports GNU retained TLSDESC.'};Path(A.out).write_text(json.dumps(report,indent=2)+'\n');print('PASS',len(rows),W)
