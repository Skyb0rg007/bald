#!/usr/bin/env python3
"""GNU -r GC preservation: dropped debug referents must not shift live maps."""
import argparse, hashlib, json, os, pathlib, subprocess
p=argparse.ArgumentParser()
p.add_argument('label')
p.add_argument('binary',type=pathlib.Path)
p.add_argument('output',type=pathlib.Path)
a=p.parse_args()
root=a.output.resolve(); assert not root.exists(); root.mkdir(parents=True)
source=pathlib.Path(__file__).resolve().parent
env=dict(os.environ,BALD_CACHE='0',LC_ALL='C')
commands=[]
def run(args,expected=0):
 args=list(map(str,args)); r=subprocess.run(args,cwd=root,env=env,capture_output=True,timeout=60)
 commands.append(dict(command=args,exit=r.returncode,stdout=r.stdout.decode(errors='replace'),stderr=r.stderr.decode(errors='replace')))
 assert r.returncode==expected,commands[-1]
 return r.stdout.decode()
for name in ['entry','functions']:
 run(['clang','--target=x86_64-linux-gnu','-c',source/(name+'.s'),'-o',root/(name+'.o')])
ld=root/'ld';ld.symlink_to(a.binary.resolve())
run([ld,'-r','--gc-sections','-e','_start','--build-id=none','-o',root/'partial.o',root/'entry.o',root/'functions.o'])
symbols=run(['readelf','-sW',root/'partial.o']);relocations=run(['readelf','-rW',root/'partial.o'])
assert ' livefn\n' in symbols and ' _start\n' in symbols
assert not any(' dead'+str(i)+'\n' in symbols for i in range(32)),symbols
assert 'R_X86_64_PLT32' in relocations and 'livefn' in relocations,relocations
run(['/usr/bin/ld','-e','_start','-o',root/'final',root/'partial.o'])
run([root/'final'],expected=42)
sha=lambda path:hashlib.sha256(path.read_bytes()).hexdigest()
report=dict(label=a.label,binary=str(a.binary.resolve()),binary_sha256=sha(a.binary.resolve()),reference=run(['/usr/bin/ld','--version']).splitlines()[0],input_sha256={name:sha(source/name) for name in ['entry.s','functions.s','verify.py']},commands=commands,partial_sha256=sha(root/'partial.o'),runtime_exit=42,passed=True)
(root/'results.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(dict(label=a.label,passed=True,runtime_exit=42)))
