import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
REPO=Path('/workspace/bald')
OUT=REPO/'docs/audit34/round14-2026-11-10'
WORK=Path(tempfile.mkdtemp(prefix='r14-marker-proof-'))
GNU='/workspace/tooling/open53-dso-runtime/usr/bin/loongarch64-linux-gnu-ld.bfd'
LLD='/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld'
parser=argparse.ArgumentParser();parser.add_argument('--candidate',default=str(REPO/'target/debug/bald'));parser.add_argument('--output',default='preempt-tls-runtime-reference.json');args=parser.parse_args()
CAND=args.candidate
BASE='/tmp/open53-optimized-candidate-98aa-bald'
LOADER='/workspace/tooling/open53-dso-runtime/usr/loongarch64-linux-gnu/lib/ld-linux-loongarch-lp64d.so.1'
AS='/workspace/tooling/open53-dso-runtime/usr/bin/loongarch64-linux-gnu-as'
ENV=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1')
ENV['LD_LIBRARY_PATH']='/workspace/tooling/open53-dso-runtime/usr/lib/x86_64-linux-gnu:'+ENV.get('LD_LIBRARY_PATH','')
def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(args,expected=0):
 p=subprocess.run(args,env=ENV,capture_output=True,text=True)
 assert p.returncode==expected, (args,p.returncode,p.stdout,p.stderr)
 return p
candidate_sha_before=digest(CAND)
linkers={'gnu':GNU,'lld':LLD}
for name,binary in [('candidate',CAND),('baseline',BASE)]:
 d=WORK/name;d.mkdir()
 for persona in ['ld','ld.lld']:(d/persona).symlink_to(binary)
 linkers[name]=str(d/'ld');linkers[name+'-lld']=str(d/'ld.lld')
base=(REPO/'crates/bald/tests/audit34_preemptrun.rs').read_text().split('const LOONGARCH_DESC_AND_IE: &str = "\\\n',1)[1].split('\n";',1)[0]+'\n'
def without_markers(source,offsets):
 for offset in offsets:source=source.replace(f'      - Offset:          {offset}\n        Type:            R_LARCH_RELAX\n','')
 return source
no_ie=without_markers(base,['0x28','0x2C'])
no_desc=without_markers(base,['0x8','0xC','0x10','0x14'])
before_ie,rest=base.split('      - Offset:          0x28\n',1)
symbols=rest.split('Symbols:',1)[1]
variants_yaml={'mixed':base,'no-marker':without_markers(no_desc,['0x28','0x2C']),'no-ie-markers':no_ie,'no-desc-markers':no_desc,'undefweak':base.replace('  - Name:            t\n    Type:            STT_TLS\n    Section:         .tdata\n    Binding:         STB_GLOBAL','  - Name:            t\n    Type:            STT_TLS\n    Binding:         STB_WEAK'),'desc_only':before_ie+'Symbols:'+symbols}
renamed=no_ie.replace('.text','.text.second').replace('.tdata','.tdata.second').replace('get_desc','get_desc2').replace('get_ie','get_ie2').replace(' t\n',' t2\n')
sections,symbols=base.split('Symbols:\n',1)
second_sections,second_symbols=renamed.split('Symbols:\n',1)
second_sections=second_sections.split('Sections:\n',1)[1]
variants_yaml.update(together=sections+second_sections+'Symbols:\n'+symbols.removesuffix('...\n')+second_symbols,second=renamed)
for name,yaml in variants_yaml.items():
 path=WORK/(name+'.yaml');path.write_text(yaml);run(['yaml2obj',str(path),'-o',str(path.with_suffix('.o'))])
asmhead='.text\n.globl {name}\n.type {name},@function\n{name}:\n'
desc=' addi.d $sp,$sp,-16\n st.d $ra,$sp,8\n la.tls.desc $a0,{sym}\n ldx.w $a0,$a0,$tp\n ld.d $ra,$sp,8\n addi.d $sp,$sp,16\n ret\n'
ie=' la.tls.ie $t0,t\n ldx.w $a0,$t0,$tp\n ret\n'
def assemble(name,source):
 p=WORK/(name+'.s');p.write_text(source);run([AS,str(p),'-o',str(p.with_suffix('.o'))]);return name+'.o'
def tls_definition(sym,n):return f'.section .tdata,"awT",@progbits\n.globl {sym}\n.type {sym},@tls_object\n{sym}: .word {n}\n'
assemble('desc_define',asmhead.format(name='get_desc')+desc.format(sym='t')+tls_definition('t',5))
assemble('desc_undef',asmhead.format(name='get_desc')+desc.format(sym='t')+'.type t,@tls_object\n')
assemble('ie_define',asmhead.format(name='get_ie')+ie+tls_definition('t',5))
assemble('ie_undef',asmhead.format(name='get_ie')+ie+'.type t,@tls_object\n')
assemble('desc_other',asmhead.format(name='get_desc')+desc.format(sym='t2')+tls_definition('t2',9))
assemble('preload',tls_definition('t',7))
run([GNU,'-shared',str(WORK/'preload.o'),'-o',str(WORK/'preload.so')])
start=WORK/'start.s';start.write_text('.text\n.globl _start\n_start:\n bl get_desc\n or $s0,$a0,$zero\n bl get_ie\n add.w $a0,$a0,$s0\n li.w $a7,93\n syscall 0\n');run([AS,str(start),'-o',str(WORK/'start.o')])
assemble('start_four','.text\n.globl _start\n_start:\n bl get_desc\n or $s0,$a0,$zero\n bl get_ie\n add.w $s0,$a0,$s0\n bl get_desc2\n add.w $s0,$a0,$s0\n bl get_ie2\n add.w $a0,$a0,$s0\n li.w $a7,93\n syscall 0\n')
variants=[('mixed',['mixed.o'],True,10),('mixed-no-relax',['mixed.o'],False,10),('no-marker',['no-marker.o'],True,10),('no-marker-no-relax',['no-marker.o'],False,10),('cross-desc-first',['desc_define.o','ie_undef.o'],True,10),('cross-ie-first',['ie_undef.o','desc_define.o'],True,10),('cross-ie-def-first',['ie_define.o','desc_undef.o'],True,10),('cross-desc-undef-first',['desc_undef.o','ie_define.o'],True,10),('unrelated',['desc_other.o','ie_define.o'],True,14),('no-ie-markers',['no-ie-markers.o'],True,10),('no-desc-markers',['no-desc-markers.o'],True,10),('per-target-same-file',['together.o'],True,10),('per-target-separate',['mixed.o','second.o'],True,10),('per-target-reverse',['second.o','mixed.o'],True,10),('weak',['undefweak.o'],True,None),('descriptor-only',['desc_only.o'],True,None)]
rows=[]
for name,objects,relax,expected in variants:
 for linker in linkers:
  d=WORK/(name+'-'+linker);d.mkdir();lib=d/'libmixed.so'
  cmd=[linkers[linker],*(['--no-fork','--threads=1']if linker.startswith(('candidate','baseline'))else['--threads=1']if linker=='lld'else[]),'-shared','-soname','libmixed.so',*(() if relax else ('--no-relax',)),*[str(WORK/o) for o in objects],'-o',str(lib)]
  run(cmd)
  relocs=run(['llvm-readelf','-rW',str(lib)]).stdout
  got_desc='R_LARCH_TLS_DESC64' in relocs;got_ie='R_LARCH_TLS_TPREL64' in relocs
  expected_desc=name in ['descriptor-only','unrelated'] or linker in ['lld','candidate-lld','baseline','baseline-lld'] or (name in ['no-marker','no-marker-no-relax','no-ie-markers'] and linker in ['gnu','candidate']) or name.startswith('per-target')
  assert got_desc==expected_desc,(name,linker,relocs)
  assert got_ie==(name!='descriptor-only'),(name,linker,relocs)
  if name.startswith('per-target'):
   descriptors=[line for line in relocs.splitlines() if 'R_LARCH_TLS_DESC64' in line]
   assert len(descriptors)==(1 if linker in ['gnu','candidate'] else 2),(name,linker,relocs)
   if linker in ['gnu','candidate']:assert ' t2 +' in descriptors[0],(name,linker,relocs)
  row={'variant':name,'linker':linker,'link_exit':0,'descriptor_relocation':got_desc,'initial_exec_relocation':got_ie,'relocations':relocs,'image_sha256':digest(lib)}
  if expected is not None:
   if name.startswith('per-target'):expected=20
   exe=d/'start';run([GNU,str(WORK/('start_four.o' if name.startswith('per-target') else 'start.o')),'-L'+str(d),'-lmixed','--dynamic-linker','/lib64/ld-linux-loongarch-lp64d.so.1','-o',str(exe)])
   runtime=['qemu-loongarch64-static',LOADER,'--library-path',str(d),str(exe)]
   runtime_expected = -11 if linker=='gnu' and name=='no-desc-markers' else expected
   p=run(runtime,runtime_expected);row.update(runtime_exit=p.returncode,runtime_expected=runtime_expected)
   if runtime_expected == -11:row['known_reference_defect']='GNU2.44 removes DESC64 but leaves markerless descriptor call targeting the IE slot, SIGSEGV; candidate runs correctly'
   if name in ['mixed','mixed-no-relax','no-marker','no-marker-no-relax']:
    p=run(runtime[:-1]+['--preload',str(WORK/'preload.so'),str(exe)],-11 if runtime_expected==-11 else 14)
    row.update(preload_exit=p.returncode,preload_expected=-11 if runtime_expected==-11 else 14)
  rows.append(row)
report={'process_policy':'Bald --no-fork --threads=1; LLD --threads=1; RAYON_NUM_THREADS=1. Fixture bytes and functional assertions unchanged.','finding':'A34-PREEMPTRUN-01','scope':'Actual GNU2.44/LLD23/baseline3044/candidate structural and QEMU runtime controls','candidate':{'path':CAND,'sha256_before':candidate_sha_before},'baseline':{'path':BASE,'sha256':digest(BASE)},'loader':{'path':LOADER,'version':'glibc2.41; validates instruction/TLS behavior, not glibc2.39 descriptor rejection'},'tools':{'gnu':run([GNU,'--version']).stdout.splitlines()[0],'lld':run([LLD,'--version']).stdout.splitlines()[0]},'workdir':str(WORK),'links':len(rows),'runtime_checks':sum('runtime_exit' in r for r in rows),'preload_checks':sum('preload_exit' in r for r in rows),'all_expected_outcomes_match':True,'all_candidate_runs_pass':True,'known_gnu_neighbor_failure':'Marked IE + unmarked descriptor drops DESC64 but fails to rewrite descriptor call, SIGSEGV. Candidate rewrites correctly.','rows':rows}
report['candidate']['sha256_after']=digest(CAND)
assert report['candidate']['sha256_before']==report['candidate']['sha256_after']
(OUT/args.output).write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k!='rows'},indent=2))
