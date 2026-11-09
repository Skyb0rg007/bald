#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,subprocess,struct
root=Path(__file__).resolve().parent
repo=Path('/workspace/bald')
namespace='ArchiveValidationNamespaceWithLongStableTemplateNames'
inner='NativeArchiveTemplateInstantiationWithLongPrefixForIndexVerification'
function='archiveFunctionTemplateForMemberChain'
common=f'''namespace {namespace} {{ namespace {inner} {{
template<unsigned N> __attribute__((noinline)) int {function}() {{
    if constexpr (N == 4095) return 42;
    else return {function}<N + 1>();
}}
'''
flags=['clang++','-target','x86_64-linux-gnu','-std=c++17','-O2','-fno-inline','-fno-optimize-sibling-calls','-fno-exceptions','-fno-rtti','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-stack-protector','-c']
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(a): return subprocess.run(list(map(str,a)),cwd=root,check=True,capture_output=True)
def source(name,text):
    src=root/(name+'.cpp');obj=root/(name+'.o');src.write_text(text);run([*flags,src,'-o',obj]);return obj
head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
members=[]
for m in range(64):
    members.append(source('native'+str(m),common+f'extern template int {function}<{(m+1)*64}>();\ntemplate int {function}<{m*64}>();\n}}}}\n'))
start=source('archive-start',common+f'extern template int {function}<0>();\n}}}}\nextern "C" int _start() {{ return {namespace}::{inner}::{function}<0>(); }}\n')
archive=root/'native.a';run(['llvm-ar','rcsD',archive,*members])
# Decode native ELF tables to prove this case exercises actual weak COMDAT rows.
proof=[]
for m,p in enumerate(members):
    d=p.read_bytes();at=struct.unpack_from('<Q',d,40)[0];size,count=struct.unpack_from('<HH',d,58);sections=[struct.unpack_from('<IIQQQQIIQQ',d,at+i*size) for i in range(count)];symtab=next(s for s in sections if s[1]==2);strings=sections[symtab[6]];sb=d[strings[4]:strings[4]+strings[5]];defs=[]
    for off in range(symtab[4]+symtab[7]*24,symtab[4]+symtab[5],24):
        name,info,other,section,value,n=struct.unpack_from('<IBBHQQ',d,off)
        if section:
            nm=sb[name:sb.index(0,name)];defs.append((nm.decode(),info))
    assert len(defs)==64 and all(info==0x22 for _,info in defs), (m,defs)
    groups=sum(s[1]==17 for s in sections);assert groups==64,(m,groups)
    proof.append({'member':m,'weak_functions':len(defs),'comdat_groups':groups,'name_lengths':[len(n) for n,_ in defs]})
assert head==subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
record={'purpose':'Additional actual C++ weak/COMDAT archive diagnostic; original38 controls untouched','head_at_preparation':head,'shape':{'members':64,'weak_template_functions_per_member':64,'comdat_groups_per_member':64,'chain_functions':4096},'member_proof':proof,'compile_arguments':flags,'baseline':'/tmp/recent100-optimized-baseline-bald','baseline_sha256':sha('/tmp/recent100-optimized-baseline-bald'),'arguments':['--no-fork','--threads=1',str(start),str(archive),'-o',str(root/'image')],'environment':{'BALD_CACHE':'0','RAYON_NUM_THREADS':'1','LANG':'C','LC_ALL':'C','TZ':'UTC'},'inputs_sha256':{p.name:sha(p) for p in sorted(root.iterdir()) if p.suffix in ('.cpp','.o','.a')},'clang_version':run(['clang++','--version']).stdout.decode().splitlines()[0]}
(root/'input-receipt.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({'directory':str(root),'members':64,'weak_functions':4096,'comdat_groups':4096,'name_lengths':sorted(set(length for p in proof for length in p['name_lengths'])),'archive_bytes':archive.stat().st_size,'archive_sha256':sha(archive),'head':head}))
