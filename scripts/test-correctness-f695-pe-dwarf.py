#!/usr/bin/env python3
"""F695: exact PE base relocations precede DWARF and survive debug stripping."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--bin-dir',type=Path,required=True)
parser.add_argument('--reference-dir',type=Path,required=True)
parser.add_argument('--out',type=Path,required=True)
parser.add_argument('--pointer-count',type=int,default=3000)
a=parser.parse_args();a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=True)

def run(command,cache=False):
    p=subprocess.run(list(map(str,command)),capture_output=True,timeout=120,env={**os.environ,'BALD_CACHE':'1' if cache else '0'})
    assert p.returncode==0,(command,p.returncode,p.stderr.decode(errors='replace'))
    return p.stdout

def sections(path):
    b=path.read_bytes();pe=struct.unpack_from('<I',b,60)[0]
    n=struct.unpack_from('<H',b,pe+6)[0];opt=struct.unpack_from('<H',b,pe+20)[0]
    sym,count=struct.unpack_from('<II',b,pe+12);strings=sym+count*18
    align=struct.unpack_from('<I',b,pe+24+32)[0]
    magic=struct.unpack_from('<H',b,pe+24)[0]
    image_base=struct.unpack_from('<I' if magic==0x10b else '<Q',b,pe+24+(28 if magic==0x10b else 24))[0]
    result=[]
    for i in range(n):
        name,size,rva,raw,offset=struct.unpack_from('<8sIIII',b,pe+24+opt+40*i)
        name=name.rstrip(b'\0')
        if name.startswith(b'/'):
            at=strings+int(name[1:]);name=b[at:b.index(b'\0',at)]
        result.append((name.decode(),size,rva,b[offset:offset+raw]))
    return result,align,image_base

source=a.out/'main.c'
source.write_text('int g=7; int *p=&g; int f(int x){return x+g;} int mainCRTStartup(void){return f(1);}\n')
if a.pointer_count:
    with source.open('a') as stream: stream.write(f'int *many[{a.pointer_count}]={{[0 ... {a.pointer_count-1}]=&g}};\n')
passed=[]
for arch,target,emulation,gnu in [
    ('amd64','x86_64-windows-msvc','i386pep','x86_64-w64-mingw32-ld'),
    ('arm64','aarch64-windows-msvc','arm64pe',None),
    ('i386','i686-windows-msvc','i386pe','i686-w64-mingw32-ld')]:
    obj=a.out/(arch+'.obj');run(['clang','--target='+target,'-gdwarf','-O1','-c',source,'-o',obj])
    refs_source=a.out/(arch+'-refs.s')
    pointer='.long' if arch=='i386' else '.quad'
    refs_source.write_text('.section .debug_extra,"dr"\n.byte 1,2,3\n.globl debug_target\ndebug_target: .byte 42\n.section .refs,"dw"\n'+pointer+' debug_target\n.rva debug_target\n.secidx debug_target\n.secrel32 debug_target\n')
    refs_obj=refs_source.with_suffix('.obj')
    run(['llvm-mc','-triple='+target,'-filetype=obj',refs_source,'-o',refs_obj])
    for driver in ['lld-link' ,'ld.lld',*(['ld'] if gnu else [])]:
        for candidate in [True,False]:
            directory=a.out/(arch+'-'+driver+('-candidate' if candidate else '-reference'))
            directory.mkdir(exist_ok=True)
            linker=directory/driver
            linker.unlink(missing_ok=True)
            linker.symlink_to((a.bin_dir/'bald-pe').resolve() if candidate else Path('/usr/bin/'+gnu) if driver=='ld' else (a.reference_dir/driver).resolve())
            output=directory/'image.exe'
            if driver=='lld-link':
                command=[linker,'/nodefaultlib','/debug:dwarf','/entry:mainCRTStartup','/subsystem:console',*(['/safeseh:no'] if arch=='i386' else []),obj,refs_obj,'/out:'+str(output)]
            else:
                command=[linker,'-m',emulation,'-e','mainCRTStartup','--dynamicbase',obj,*([] if driver=='ld' else [refs_obj]),'-o',output]
            run(command)
            if candidate:
                fresh=sections(output)
                run(command,cache=True)
                run(command,cache=True)
                assert sections(output)==fresh, (driver,arch,'cached section geometry changed')
            original,align,image_base=sections(output)
            names=[s[0] for s in original]
            assert '.reloc' in names and any(n.startswith('.debug_') for n in names),names
            reloc=names.index('.reloc')
            table=original[reloc][3][:original[reloc][1]]
            position=0
            while position<len(table):
                page,size=struct.unpack_from('<II',table,position)
                assert size>=8 and size%4==0 and position+size<=len(table)
                position+=size
            assert position==len(table)
            assert all(reloc<index for index,name in enumerate(names) if name.startswith('.debug_')),names
            if driver!='ld':
                target_index=names.index('.debug_extra')
                target_rva=original[target_index][2]+3
                payload=next(row[3] for row in original if row[0]=='.refs')
                width=4 if arch=='i386' else 8
                assert int.from_bytes(payload[:width],'little')==image_base+target_rva,(driver,arch,payload[:width].hex(),target_rva)
                assert struct.unpack_from('<I',payload,width)[0]==target_rva
                assert struct.unpack_from('<H',payload,width+4)[0]==target_index+1
                assert struct.unpack_from('<I',payload,width+6)[0]==3
            # Keep the actual DWARF valid, including offsets between debug sections.
            run(['llvm-dwarfdump','--verify',output])
            stripped=directory/'stripped.exe';run(['llvm-strip','--strip-debug',output,'-o',stripped])
            after,_,_=sections(stripped)
            assert not any(row[0].startswith('.debug_') for row in after)
            for left,right in zip(after,after[1:]):
                expected=(left[2]+left[1]+align-1)&-align
                assert right[2]==expected,(driver,arch,left[:3],right[:3],expected)
            assert next(row for row in original if row[0]=='.reloc')==next(row for row in after if row[0]=='.reloc')
            passed.append({'architecture':arch,'driver':driver,'candidate':candidate,'sections':names})
            if driver=='lld-link':
                if arch!='arm64':
                    fixed=directory/'fixed.exe'
                    run([*command[:-1],'/fixed','/out:'+str(fixed)])
                    fixed_sections,_,_=sections(fixed)
                    assert not any(row[0]=='.reloc' for row in fixed_sections)
                    run(['llvm-dwarfdump','--verify',fixed])
                without=directory/'no-debug.exe'
                run([token for token in command[:-1] if token not in ['/debug:dwarf',refs_obj]]+['/debug:none','/out:'+str(without)])
                no_debug,_,_=sections(without)
                assert not any(row[0].startswith('.debug_') for row in no_debug)

(a.out/'report.json').write_text(json.dumps({'passed':passed},indent=2)+'\n')
print(json.dumps({'passed':len(passed)}))
