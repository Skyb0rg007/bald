#!/usr/bin/env python3
"""Read-only-source, separate 128-byte-name version of the native chain shape."""
from pathlib import Path
import hashlib, json, subprocess
root=Path(__file__).resolve().parent
repo=Path('/workspace/bald')
def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def run(command):
    subprocess.run(list(map(str,command)),cwd=root,check=True,capture_output=True)
def symbol(index):
    stem=f'_ZN12archivebench11ArchiveUnitILm{index:04d}EE'
    return (stem+'LongTemplateArgument'*10)[:127]+'E'
def source(name,text):
    src=root/(name+'.s'); obj=root/(name+'.o')
    src.write_text(text+'\n.section .note.GNU-stack,"",@progbits\n')
    run(['clang','-target','x86_64-linux-gnu','-x','assembler','-c',src,'-o',obj])
    return obj
names=[symbol(i) for i in range(4096)]
assert len(set(names))==4096 and all(len(name)==128 for name in names)
head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
receipt=json.loads((repo/'docs/audit34/recent100-2026-11-09/integration/candidate-build-receipt.json').read_text())
manifest={name:digest(repo/name) for name in receipt['production_file_sha256']}
assert manifest==receipt['production_file_sha256']
members=[]
for member in range(64):
    text='.text\n'
    for i in range(member*64,(member+1)*64):
        body=f'call {names[i+1]}\nret\n' if i<4095 else 'mov $42, %eax\nret\n'
        text+=f'.globl {names[i]}\n.type {names[i]},@function\n{names[i]}: {body}'
    members.append(source('native'+str(member),text))
archive=root/'native.a'; run(['llvm-ar','rcsD',archive,*members])
start=source('archive-start','.text\n.globl _start\n_start: call '+names[0]+'\nret\n')
assert head==subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
assert manifest=={name:digest(repo/name) for name in manifest}
result={'purpose':'Additional diagnostic only; existing38 controls and threshold unchanged','shape':{'members':64,'functions_per_member':64,'function_name_bytes':128,'chain_functions':4096},'head':head,'production_file_sha256':manifest,'inputs_sha256':{p.name:digest(p) for p in sorted(root.iterdir()) if p.suffix in ('.s','.o','.a')},'baseline':'/tmp/recent100-optimized-baseline-bald','baseline_sha256':digest('/tmp/recent100-optimized-baseline-bald'),'driver':'ld','arguments':['--no-fork','--threads=1',str(start),str(archive),'-o',str(root/'image')],'environment':{'BALD_CACHE':'0','RAYON_NUM_THREADS':'1','LANG':'C','LC_ALL':'C','TZ':'UTC'},'required_measurement':'Three alternating Callgrind Ir pairs; exact output byte equality; binary/HEAD/production/input digests before and after; same1% threshold if claiming qualification','clang_version':subprocess.check_output(['clang','--version'],text=True).splitlines()[0],'llvm_ar_version':subprocess.check_output(['llvm-ar','--version'],text=True).splitlines()[0]}
(root/'input-receipt.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({'root':str(root),'members':len(members),'name_length':len(names[0]),'archive_bytes':archive.stat().st_size,'head':head,'archive_sha256':digest(archive)}))
