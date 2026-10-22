#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Local A53 repairs: fresh-link/runtime oracles and repeated patch/null loops."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import unicorn as uc
from unicorn import arm64_const as reg
BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())

def execute(path):
    image=path.read_bytes();big=image[5]==2;order='>' if big else '<'
    entry,phoff=struct.unpack_from(order+'QQ',image,24)
    size,count=struct.unpack_from(order+'HH',image,54)
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM | (uc.UC_MODE_BIG_ENDIAN if big else 0))
    segments=[];ranges=[]
    for index in range(count):
        at=phoff+index*size
        if struct.unpack_from(order+'I',image,at)[0]!=1:continue
        offset,address,_,filesz,memsz=struct.unpack_from(order+'QQQQQ',image,at+8)
        segments.append((address,memsz,image[offset:offset+filesz]))
    for address,size,_ in sorted(segments):
        low,high=address&~4095,(address+size+4095)&~4095
        if ranges and low<=ranges[-1][1]:ranges[-1]=(ranges[-1][0],max(high,ranges[-1][1]))
        else:ranges.append((low,high))
    for low,high in ranges:
        if high>low:machine.mem_map(low,high-low)
    for address,_,payload in segments:
        if payload:machine.mem_write(address,payload)
    stack,stop=0x50000000,0x70000000
    machine.mem_map(stack,1<<20);machine.mem_map(stop,4096)
    machine.reg_write(reg.UC_ARM64_REG_SP,stack+(1<<20)-4096)
    machine.reg_write(reg.UC_ARM64_REG_LR,stop)
    machine.emu_start(entry,stop,count=100000)
    assert machine.reg_read(reg.UC_ARM64_REG_PC)==stop,'instruction budget exhausted'
    return machine.reg_read(reg.UC_ARM64_REG_X0)&0xffffffff

def instruction(path,name,relative):
    symbols=subprocess.check_output(['llvm-nm','--defined-only',path],text=True)
    address=int(next(row.split()[0] for row in symbols.splitlines() if row.split()[-1]==name),16)+relative
    image=path.read_bytes();order='>' if image[5]==2 else '<'
    phoff=struct.unpack_from(order+'Q',image,32)[0];size,count=struct.unpack_from(order+'HH',image,54)
    for index in range(count):
        at=phoff+index*size
        if struct.unpack_from(order+'I',image,at)[0]!=1:continue
        offset,base,_,filesz=struct.unpack_from(order+'QQQQ',image,at+8)
        if base<=address and address+4<=base+filesz:
            return struct.unpack_from('<I',image,offset+address-base)[0]
    raise AssertionError('instruction is not file-backed')

def fixed(pad,neighbour):
    source=f'''.text
.globl _start
.type _start,%function
_start:{pad}
stp x19,x30,[sp,#-16]!
bl edit
'''
    if neighbour:source+='mov x19,x0\nbl fixed\nadd x0,x0,x19\n'
    source+='ldp x19,x30,[sp],#16\nret\n.size _start,.-_start\n'
    if neighbour:source+='''.section .text.fixed,"ax"
.type fixed,%function
fixed:mov x2,#1
mov x3,#2
mov x4,#3
ldr x5,[sp]
madd x0,x2,x3,x4
ret
.size fixed,.-fixed
'''
    return source

def source(kind,pad,hazard,value):
    text=f'.section .text.edit,"ax"\n.balign {4096 if kind=="page" else 4}\n.globl edit\n.type edit,%function\nedit:{pad}\n'
    if kind=='multiply':text+=f'mov x2,#6\nmov x3,#7\nmov x4,#{value}\n'+('ldr x5,[sp]' if hazard else 'nop')+'\nmadd x0,x2,x3,x4\nret\n'
    else:
        text+=f'mov x0,#{value}\nb sequence\n.org 0x100\n.quad 55\n.org 0xff8\nsequence:.inst 0x90000001\n'+('ldr x2,[sp]' if hazard else 'nop')+'\nldr x3,[x1,#0x100]\nadd x0,x0,x3\nret\n'
    return text+'.size edit,.-edit\n'

class Errata(unittest.TestCase):
    def test_repeated_site_creation_retirement_and_reverts(self):
        for triple in ['aarch64-linux-gnu','aarch64_be-linux-gnu']:
            for kind,flag in [('multiply','--fix-cortex-a53-835769'),('page','--fix-cortex-a53-843419=adrp'),('page','--fix-cortex-a53-843419=adr')]:
                for cet in [False,True]:
                    for initial in [False,True]:
                        with self.subTest(triple=triple,flag=flag,cet=cet,initial=initial),tempfile.TemporaryDirectory(prefix='bald-a53-') as directory:
                            d=Path(directory);(d/'scratch').mkdir()
                            def run(args,fresh=False):
                                r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                                self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                            def asm(name,text):
                                (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
                            pad='bti c' if cet else 'nop'
                            asm('fixed',fixed(pad,kind=='multiply'))
                            flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1',flag,'-e','_start','fixed.o','edit.o']
                            if cet:flags+=['-z','rewrite-endbr']
                            states=[(initial,0),(not initial,1),(True,2),(initial,0),(False,3),(True,1),(False,3),(initial,0)]
                            for step,(hazard,value) in enumerate(states):
                                asm('edit',source(kind,pad,hazard,value))
                                log=run([BINARY,*flags,'-o','out'])
                                if step:self.assertIn('patch-link:',log,(triple,flag,cet,step,log))
                                run([BINARY,*flags,'-o','scratch/fresh'],True)
                                self.assertEqual((d/'out').read_bytes(),(d/'scratch/fresh').read_bytes(),(triple,flag,cet,step))
                                run([CONTROL,*flags,'-o','scratch/control'],True)
                                if kind=='multiply' or flag.endswith('=adrp'):
                                    at=20 if kind=='multiply' else 0x1000
                                    self.assertEqual(instruction(d/'out','edit',at)&0xfc000000,0x14000000 if hazard else (0x98000000 if kind=='multiply' else 0xf8000000))
                                else:
                                    self.assertEqual(instruction(d/'out','edit',0xff8)&0x9f000000,0x10000000 if hazard else 0x90000000)
                                if kind=='multiply':self.assertEqual(instruction(d/'out','fixed',16)&0xfc000000,0x14000000)
                                expected=execute(d/'scratch/control')
                                self.assertEqual(execute(d/'out'),expected)
                                self.assertEqual(execute(d/'scratch/fresh'),expected)
                                if kind=='multiply':self.assertEqual(expected,47+value)
                                else:self.assertEqual(expected,55+value)
                                self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))

    def test_growth_shrink_archives_and_data_only_changes(self):
        for triple in ['aarch64-linux-gnu','aarch64_be-linux-gnu']:
            for container in ['loose','archive','thin']:
                with self.subTest(triple=triple,container=container),tempfile.TemporaryDirectory(prefix='bald-a53-container-') as directory:
                    d=Path(directory);(d/'scratch').mkdir()
                    def run(args,fresh=False):
                        r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                        self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                    def asm(name,text):
                        (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
                    asm('fixed',fixed('nop',True))
                    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','--fix-cortex-a53-835769','-e','_start','fixed.o','edit.o' if container=='loose' else 'libedit.a']
                    # Stay within the initial slot, moving both the hazard and
                    # subsequent relocation windows through repeated reverts.
                    states=[(False,0,16),(True,1,20),(True,2,24),(False,3,16),(True,1,20),(False,0,16)]
                    for step,(hazard,value,padding) in enumerate(states):
                        text=source('multiply','nop',hazard,value).replace('mov x2,#6',f'.space {padding},0\nmov x2,#6')
                        # Padding must be executable NOPs rather than zeros.
                        text=text.replace(f'.space {padding},0', '\n'.join(['nop']*(padding//4)))
                        asm('edit',text+f'.data\n.quad {step}\n')
                        if container!='loose':
                            if (d/'libedit.a').exists():(d/'libedit.a').unlink()
                            run(['llvm-ar','rcsT' if container=='thin' else 'rcs','libedit.a','edit.o'])
                        log=run([BINARY,*flags,'-o','out'])
                        if step:self.assertIn('patch-link:',log,(triple,container,step,log))
                        run([BINARY,*flags,'-o','scratch/fresh'],True)
                        self.assertEqual((d/'out').read_bytes(),(d/'scratch/fresh').read_bytes(),(triple,container,step))
                        run([CONTROL,*flags,'-o','scratch/control'],True)
                        self.assertEqual(execute(d/'out'),execute(d/'scratch/control'))
                        self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))

    def test_relocated_instruction_windows_move_with_the_repair(self):
        for triple in ['aarch64-linux-gnu','aarch64_be-linux-gnu']:
            with self.subTest(triple=triple),tempfile.TemporaryDirectory(prefix='bald-a53-window-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
                asm('fixed',fixed('nop',True))
                flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','--fix-cortex-a53-835769','-e','_start','fixed.o','edit.o']
                raw=int.from_bytes(bytes.fromhex('4010039bc0035fd6'),'big' if '_be' in triple else 'little')
                for step,(hazard,padding) in enumerate([(True,16),(False,20),(True,24),(True,16),(False,20),(True,24),(True,16)]):
                    text=source('multiply','nop',hazard,step).replace('mov x2,#6','\n'.join(['nop']*(padding//4))+'\nmov x2,#6')
                    text=text.replace('madd x0,x2,x3,x4\nret', '.reloc ., R_AARCH64_ABS64, raw\n.inst 0\n.inst 0')+f'.globl raw\n.set raw,{raw}\n'
                    asm('edit',text)
                    log=run([BINARY,*flags,'-o','out'])
                    if step:self.assertIn('patch-link:',log,(triple,step,log))
                    run([CONTROL,*flags,'-o','scratch/control'],True)
                    self.assertEqual(execute(d/'out'),execute(d/'scratch/control'))
                    self.assertEqual(execute(d/'out'),47+step)
                    self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))

    def test_missing_current_repair_publication_forces_a_full_link(self):
        with tempfile.TemporaryDirectory(prefix='bald-a53-stale-') as directory:
            d=Path(directory)
            def run(args):
                r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
            def asm(name,text):
                (d/(name+'.s')).write_text(text);run(['clang','-target','aarch64-linux-gnu','-c',name+'.s','-o',name+'.o'])
            asm('fixed',fixed('nop',True))
            flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','--fix-cortex-a53-835769','-e','_start','fixed.o','edit.o','-o','out']
            asm('edit',source('multiply','nop',False,0));run([BINARY,*flags])
            old=(d/'cache.elf-reuse').read_bytes()
            asm('edit',source('multiply','nop',True,1));self.assertIn('patch-link:',run([BINARY,*flags]))
            (d/'cache.elf-reuse').write_bytes(old)
            asm('edit',source('multiply','nop',False,0));log=run([BINARY,*flags])
            self.assertNotIn('patch-link:',log)
            self.assertEqual(execute(d/'out'),47)
            self.assertIn('null-link:',run([BINARY,*flags]))

if __name__=='__main__':unittest.main()
