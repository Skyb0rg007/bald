#!/usr/bin/env python3
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

bald = Path(sys.argv[1]).resolve()
expect_fixed = '--expect-fixed' in sys.argv[2:]
root = Path(tempfile.mkdtemp(prefix='round17-i386-textrel-'))
loader = Path('/workspace/scratch/round17-textrel-tools/root/usr/lib32/ld-linux.so.2')
lld = Path('/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld')
env = {**os.environ, 'BALD_CACHE':'0'}
def run(args):
    result = subprocess.run([str(a) for a in args],capture_output=True,text=True,env=env)
    if result.returncode:
        raise RuntimeError(f'{args}: {result.returncode}\n{result.stdout}{result.stderr}')
    return result.stdout
source = Path('/workspace/bald/crates/bald/tests/audit34_textrelrun.rs').read_text()
for name,constant in [('lib','I386_IE_LIB'),('main','I386_IE_MAIN')]:
    asm = re.search(rf'const {constant}: &str = r#"(.*?)"#;', source,re.S).group(1)
    (root/f'{name}.s').write_text(asm)
    run(['llvm-mc','--triple=i386-linux-gnu','--filetype=obj',root/f'{name}.s','-o',root/f'{name}.o'])
for name in ['ld','ld.lld']:(root/name).symlink_to(bald)
print('candidate',bald)
print('reference GNU',run(['/usr/bin/ld','--version']).splitlines()[0])
print('reference LLD',run([lld,'--version']).splitlines()[0])
print('runtime',run(['qemu-i386','--version']).splitlines()[0])
for name,linker in [('gnu-reference','/usr/bin/ld'),('lld23-reference',lld),('bald-gnu',root/'ld'),('bald-lld',root/'ld.lld')]:
    sub=root/name;sub.mkdir()
    run([linker,'-m','elf_i386','-shared','-z','notext','-soname','libt.so','-o',sub/'libt.so',root/'lib.o'])
    run(['/usr/bin/ld','-m','elf_i386','--dynamic-linker',loader,'-rpath',sub,'-o',sub/'main',root/'main.o',sub/'libt.so'])
    result=subprocess.run(['qemu-i386',str(sub/'main')],capture_output=True,text=True,env=env)
    print(name,'runtime exit',result.returncode)
    records = run(['readelf','-rW',sub/'libt.so'])
    print(records.strip())
    relative = 0 if name=='bald-lld' and not expect_fixed else 2
    assert records.count('R_386_RELATIVE') == relative, (name, records)
    assert records.count('R_386_TLS_TPOFF') == 2, (name, records)
    if name!='bald-lld' or expect_fixed:assert result.returncode==0,(name,result.stderr)
    else:assert result.returncode==-11,(name,result.stderr)
print('artifacts',root)
