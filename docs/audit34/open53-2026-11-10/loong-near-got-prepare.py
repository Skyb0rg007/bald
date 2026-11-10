from pathlib import Path
import subprocess,os,json,hashlib
p=Path(__file__).resolve().parent
env=dict(os.environ)
llvm='/workspace/.bald-tools/llvm/usr/lib/llvm-18/bin'
ref='/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld'
base='/tmp/open53-optimized-baseline-5a148-bald'
rows=[]
for shape in ['same-input-section','cross-input-section']:
 src='.text\n.globl _start\n_start:\n'
 for i in range(1024):src+=f'pcalau12i $t0, %got_pc_hi20(target{i})\nld.d $t0, $t0, %got_pc_lo12(target{i})\n'
 src+='li.w $a0,42\nli.w $a7,93\nsyscall 0\n'
 if shape=='cross-input-section':src+='.data\n'
 src+='.p2align 3\n'
 for i in range(1024):src+=f'.globl target{i}\n.hidden target{i}\n.type target{i},@object\n.size target{i},8\ntarget{i}: .quad {i}\n'
 source=p/(shape+'.s');obj=p/(shape+'.o');source.write_text(src)
 subprocess.run([llvm+'/llvm-mc','-filetype=obj','-triple','loongarch64-linux-gnu','-mattr=-relax',str(source),'-o',str(obj)],check=True,env=env)
 argv=['--no-fork','--threads=1','-static','--no-relax',str(obj),'-o','image']
 # Reference LLD does not have bald's process/thread switches.
 image=p/(shape+'-lld23');subprocess.run([ref,'-static','--no-relax',str(obj),'-o',str(image)],check=True,env=env)
 header=subprocess.run([llvm+'/llvm-readelf','-SW',str(image)],capture_output=True,text=True,check=True).stdout
 dis=subprocess.run([llvm+'/llvm-objdump','-d','--section=.text',str(image)],capture_output=True,text=True,check=True).stdout
 (p/(shape+'-lld23.sections.txt')).write_text(header);(p/(shape+'-lld23.disassembly.txt')).write_text(dis)
 rows.append(dict(shape=shape,input=str(obj),source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),input_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),argv=argv,reference_ld_d_count=dis.count('\tld.d\t'),reference_got=[line for line in header.splitlines() if ' .got ' in line]))
(p/'receipt.json').write_text(json.dumps(dict(baseline=base,baseline_sha256=hashlib.sha256(Path(base).read_bytes()).hexdigest(),reference=ref,cases=rows),indent=2)+'\n')
print((p/'receipt.json').read_text())
