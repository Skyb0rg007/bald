from pathlib import Path
import os, subprocess
from concurrent.futures import ThreadPoolExecutor
p=Path(__file__).resolve().parent
mc=os.environ.get('BALD_PERF_LLVM_MC','llvm-mc')
(p/'obj').mkdir(exist_ok=True)
inputs=[]
for i in range(256):
    s=['.text']
    for j in range(128):
        n=i*128+j
        s += [f'.globl fn{n}',f'.type fn{n},%function',f'fn{n}:','adrp x0,:got:target','ldr x0,[x0,:got_lo12:target]','ldr w0,[x0]','ret']
    source=p/'obj'/f'f{i:03}.s';source.write_text('\n'.join(s)+'\n');inputs.append(source)
(p/'obj'/'data.s').write_text('.local huge\nhuge = 0x200000000\n.data\n.p2align 3\n.globl target\ntarget: .word 42\n.section .extra, "a"\n.word 7\n')
inputs.append(p/'obj'/'data.s')
for name,target in [('start','target'),('alias-start','near')]:
    (p/'obj'/f'{name}.s').write_text(f'.text\n.globl _start\n.type _start,%function\n_start:\nadrp x0,:got:{target}\nldr x0,[x0,:got_lo12:{target}]\nldr w0,[x0]\nmov x8,#93\nsvc #0\n')
    inputs.append(p/'obj'/f'{name}.s')
def assemble(source):
    subprocess.run([mc,'-triple=aarch64-linux-gnu','-filetype=obj',str(source),'-o',str(source.with_suffix('.o'))],check=True)
with ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(assemble,inputs))
objects=[p/'obj'/f'f{i:03}.o' for i in range(256)]+[p/'obj'/'data.o']
(p/'near.ld').write_text('near = target;\n')
(p/'overwrite.ld').write_text('OVERWRITE_SECTIONS { .unused : { *(.never_matches) } }\n')
(p/'inputs.rsp').write_text('\n'.join(map(str,objects))+'\n')
print(f'{len(objects)} corpus objects, 32768 named functions, 65536 function GOT relocations; unrelated localABS=8GiB')
