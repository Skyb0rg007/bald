"""Run retained PIE loader-field edits under the host ELF loader."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(__doc__)
p.add_argument('binary', type=Path)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
binary = str(a.binary.resolve())
loader = '/lib64/ld-linux-x86-64.so.2'
assert Path(loader).exists(), 'native x86-64 ELF loader required'
rows = []
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    def run(args, fresh=False):
        r = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache')), capture_output=True, text=True)
        assert r.returncode == 0, (args, r.stderr)
        return r.stderr
    (d/'fixed.s').write_text('''.text
.globl _start
_start: movq pointer(%rip),%rax
call *%rax
mov %eax,%edi
mov $60,%eax
syscall
.section .text.a,"ax"
.globl a
.hidden a
.type a,@function
a: endbr64
mov $7,%eax
ret
.section .text.b,"ax"
.globl b
.hidden b
.type b,@function
b: endbr64
mov $9,%eax
ret
''')
    run(['clang','-c','fixed.s','-o','fixed.o'])
    for packed in [False, True]:
        flags = ['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-pie','-dynamic-linker',loader,'-z','rewrite-endbr', *(['--pack-dyn-relocs=relr'] if packed else []), 'fixed.o','edit.o']
        for step, target in enumerate(['a','b','a','b','b','a']):
            (d/'edit.s').write_text(f'.data\n.globl pointer\npointer: .quad {target}\n.quad {step}\n')
            run(['clang','-c','edit.s','-o','edit.o'])
            log = run([binary,*flags,'-o','out'])
            run([binary,*flags,'-o','fresh'], True)
            assert (d/'out').read_bytes() == (d/'fresh').read_bytes()
            expected = 7 if target == 'a' else 9
            for name in ['out','fresh']:
                r = subprocess.run([str(d/name)], capture_output=True)
                assert r.returncode == expected, (packed,step,name,r.returncode,r.stderr)
            dynamic = subprocess.check_output(['readelf','-rW',d/'out'], text=True)
            assert ('R_X86_64_RELATIVE' in dynamic) or (packed and '.relr.dyn' in dynamic), dynamic
            rows.append(dict(packed=packed,step=step,target=target,exit=expected,route='patch' if 'patch-link:' in log else 'full'))
a.output.write_text(json.dumps(rows, indent=2)+'\n')
print(f'{len(rows)} native loader generations passed')
