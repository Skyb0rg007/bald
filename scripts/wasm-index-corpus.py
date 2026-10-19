#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Add initializer and unmerged-segment stress cases to the persistent corpus."""
import argparse, hashlib, json, subprocess
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--directory',type=Path,required=True)
a=p.parse_args();d=a.directory.resolve();d.mkdir(parents=True,exist_ok=True)
def u(n):
    b=bytearray()
    while n>=128:b.append((n&127)|128);n>>=7
    b.append(n);return bytes(b)
def blob(b):return u(len(b))+b
def name(s):return blob(s.encode())
def section(k,b):return bytes([k])+blob(b)
def padded(n):return bytes(((n>>(7*i))&127)|(128 if i<4 else 0) for i in range(5))
new=[]
n=4000
# Distinct immutable imports and copied globals force repeated symbol-index
# translation. The padded code operand is relocated; initializer operands are
# unrelocated and must be remapped from input global indices.
obj=d/'initializers.o'
data=b'\0asm\1\0\0\0'+section(1,bytes([1,0x60,0,1,0x7f]))
data+=section(2,u(n)+b''.join(name('env')+name('g'+str(i))+bytes([3,0x7f,0]) for i in range(n)))
data+=section(3,b'\1\0')
data+=section(6,u(n)+b''.join(bytes([0x7f,0,0x23])+u(i)+b'\x0b' for i in range(n)))
data+=section(10,b'\1'+blob(bytes([0,0x23])+padded(2*n-1)+b'\x0b'))
symbols=u(2*n+1)+bytes([0,0,0])+name('result')
symbols+=b''.join(bytes([2,0x50])+u(i)+name('g'+str(i)) for i in range(n))
symbols+=b''.join(bytes([2,0])+u(n+i)+name('copy'+str(i)) for i in range(n))
data+=section(0,name('linking')+b'\2'+section(8,symbols))
data+=section(0,name('reloc.CODE')+bytes([4,1,7,4])+u(2*n))
obj.write_bytes(data)
new.append({'case':'initializers','arguments':['--no-entry','--no-gc-sections','--export=result','--allow-undefined',str(obj)],'expected':42,
            'imports':'{env:Object.fromEntries(Array.from({length:4000},(_,i)=>["g"+i,42]))}'})
for case in ('unmerged-map','comdat-partial'):
    folder=d/case;folder.mkdir(exist_ok=True);objects=[]
    for unit in range(2):
        src=folder/f'{unit}.cpp'
        if case=='comdat-partial':
            source='template<int N> int value=N;\n'+'\n'.join(f'template int value<{i}>;' for i in range(4000))
            if unit==0:source+='\nextern "C" int result(){return value<42>;}'
        else:
            source='\n'.join(f'__attribute__((section(".data.{unit}.{i}"))) int d{unit}_{i}={i};' for i in range(256))
            if unit==0:source+='\nextern "C" int result(){return d0_42;}'
        src.write_text(source);obj=src.with_suffix('.o')
        subprocess.run(['clang++-18','--target=wasm32','-O1','-c',str(src),'-o',str(obj)],check=True);objects.append(str(obj))
    flags=['-r'] if case=='comdat-partial' else ['--no-entry','--no-gc-sections','--export=result','--no-merge-data-segments','--emit-relocs','-Map='+str(folder/'out.map')]
    new.append({'case':case,'arguments':[*flags,*objects],'expected':42,'partial':case=='comdat-partial'})
folder=d/'signature-mismatches';folder.mkdir(exist_ok=True)
objects=[]
for unit in ('caller','provider'):
    source = ('\n'.join(f'extern long long f{i}(long long); long long (*p{i})(long long)=f{i};' for i in range(4000))+'\nint result(void){return 42;}' if unit=='caller' else
              '\n'.join(f'int f{i}(int x){{return x+{i};}}' for i in range(4000)))
    src=folder/(unit+'.c');src.write_text(source);obj=src.with_suffix('.o')
    subprocess.run(['clang-18','--target=wasm32','-O1','-c',str(src),'-o',str(obj)],check=True);objects.append(str(obj))
new.append({'case':'signature-mismatches','arguments':['--no-entry','--no-gc-sections','--export=result',*objects],'expected':42})
for case in new:
    case['input_sha256']={arg:hashlib.sha256(Path(arg).read_bytes()).hexdigest() for arg in case['arguments'] if Path(arg).is_file()}
manifest=d/'manifest.json';cases=json.loads(manifest.read_text()) if manifest.exists() else []
cases=[c for c in cases if c['case'] not in {c['case'] for c in new}]+new
manifest.write_text(json.dumps(cases,indent=2)+'\n')
