#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Localized CET/BTI body edits against independent complete-link oracles."""
import os
from pathlib import Path
import subprocess
import struct
import zlib
import sys
import tempfile
import unittest
BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())
def compress_code(path):
    data=path.read_bytes();order='>' if data[5]==2 else '<'
    table=struct.unpack_from(order+'Q',data,40)[0]
    count,strings=struct.unpack_from(order+'HH',data,60)
    headers=[list(struct.unpack_from(order+'IIQQQQIIQQ',data,table+i*64)) for i in range(count)]
    names=data[headers[strings][4]:headers[strings][4]+headers[strings][5]]
    result=bytearray(data[:64])
    for i,header in enumerate(headers):
        if i==0:continue
        name=names[header[0]:].split(b'\0')[0]
        payload=data[header[4]:header[4]+header[5]] if header[1]!=8 else b''
        if name==b'.text.bundle':
            payload=struct.pack(order+'IIQQ',1,0,len(payload),header[8])+zlib.compress(payload)
            header[2]|=0x800;header[8]=8
        result.extend(b'\0'*((-len(result))%max(header[8],1)))
        header[4]=len(result)
        if header[1]!=8:header[5]=len(payload);result.extend(payload)
    result.extend(b'\0'*((-len(result))%8))
    struct.pack_into(order+'Q',result,40,len(result))
    for header in headers:result.extend(struct.pack(order+'IIQQQQIIQQ',*header))
    path.write_bytes(result)

def function_head(path,name):
    symbols=subprocess.check_output(['llvm-nm','-P','--defined-only',str(path)],text=True)
    address=int(next(row.split()[2] for row in symbols.splitlines() if row.split()[0]==name),16)
    data=path.read_bytes();order='>' if data[5]==2 else '<'
    wide=data[4]==2
    table=struct.unpack_from(order+('Q' if wide else 'I'),data,40 if wide else 32)[0]
    count=struct.unpack_from(order+'H',data,60 if wide else 48)[0]
    for i in range(count):
        header=struct.unpack_from(order+('IIQQQQIIQQ' if wide else 'IIIIIIIIII'),data,table+i*(64 if wide else 40))
        if header[2]&4 and header[3]<=address< header[3]+header[5]:
            at=header[4]+address-header[3];return data[at:at+4]
    raise AssertionError(name)

class LandingPads(unittest.TestCase):
    def test_repeated_growth_pad_changes_and_short_functions(self):
        for triple in ['x86_64-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu']:
            with self.subTest(triple=triple), tempfile.TemporaryDirectory(prefix='bald-endbr-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                x64=triple.startswith('x86_64');kind='@function' if x64 else '%function'
                pad='endbr64' if x64 else 'bti c'
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
                    return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text(text)
                    run(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
                start='movl $7,%eax\ncall target\nmovl %eax,%edi\nmovl $60,%eax\nsyscall' if x64 else 'bl target\nmov x8,#93\nsvc #0'
                asm('fixed',f'.text\n.globl _start\n.type _start,{kind}\n_start:{pad}\n{start}\n.size _start,.-_start\n.globl kept\n.type kept,{kind}\nkept:{pad}\nret\n.size kept,.-kept\n.data\n.quad kept\n')
                flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','fixed.o','edit.o']
                for step,nops in enumerate([0,2,4,1,3,0,3,1]):
                    # A currently unrewritten head can gain a pad; a short x64
                    # function can shrink below four bytes and then grow back.
                    prefix=pad if step not in [0,3,5] else ('ret' if x64 and step in [0,5] else 'nop')
                    body='' if x64 and step in [0,5] else ('ret' if x64 else 'nop\nnop\nret')
                    asm('edit',f'.section .text.target,"ax"\n.globl target\n.type target,{kind}\ntarget:{prefix}\n.rept {nops}\n nop\n.endr\n{body}\n.size target,.-target\n')
                    log=run([BINARY,*flags,'-o','out'])
                    if step:self.assertIn('patch-link:',log,(triple,step,log))
                    run([BINARY,*flags,'-o','scratch/out'],True)
                    self.assertEqual((d/'out').read_bytes(),(d/'scratch/out').read_bytes())
                    run([CONTROL,*flags,'-o','scratch/control'],True)
                    self.assertEqual((d/'out').read_bytes(),(d/'scratch/control').read_bytes())
                    self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))

    def test_relocation_fields_covering_and_leaving_function_heads(self):
        for triple in ['x86_64-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu']:
            with self.subTest(triple=triple), tempfile.TemporaryDirectory(prefix='bald-endbr-fields-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                x64=triple.startswith('x86_64');kind='@function' if x64 else '%function'
                pad='endbr64' if x64 else 'bti c'
                raw='0xf3,0x0f,0x1e,0xfa' if x64 else '0x5f,0x24,0x03,0xd5'
                value='0x11223344fa1e0ff3' if x64 else '0x5f2403d511223344' if '_be-' in triple else '0x11223344d503245f'
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
                exit='movl $7,%edi\nmovl $60,%eax\nsyscall' if x64 else 'mov x0,#7\nmov x8,#93\nsvc #0'
                asm('fixed',f'.text\n.globl _start\n.type _start,{kind}\n_start:{pad}\n{exit}\n.size _start,.-_start\n')
                flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','fixed.o','edit.o']
                for step,offset in enumerate([0,4,8,12,4,0,8,0]):
                    prefix='' if offset==0 else f'.byte {raw}\n.space {offset-4},0x90\n'
                    asm('edit',f'.globl value\n.set value,{value}\n.section .text.target,"ax"\n.globl target\n.type target,{kind}\ntarget:\n{prefix}.quad value\n.space {32-offset-8},0x90\n.size target,.-target\n')
                    log=run([BINARY,*flags,'-o','out'])
                    if step:self.assertIn('patch-link:',log,(triple,step,log))
                    run([BINARY,*flags,'-o','scratch/out'],True)
                    self.assertEqual((d/'out').read_bytes(),(d/'scratch/out').read_bytes(),(triple,step))
                    run([CONTROL,*flags,'-o','scratch/control'],True)
                    self.assertEqual((d/'out').read_bytes(),(d/'scratch/control').read_bytes(),(triple,step))
                    self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))

    def test_byte_identical_full_links_still_replace_the_binding_proof(self):
        with tempfile.TemporaryDirectory(prefix='bald-endbr-generation-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
            def asm(name,text):
                (d/(name+'.s')).write_text(text);run(['clang','-c',name+'.s','-o',name+'.o'])
            def entry(address_taken):
                call='.byte 0xe8\n.long target-.-4' if address_taken else 'call target'
                asm('fixed',f'.text\n.globl _start\n.type _start,@function\n_start:endbr64\n{call}\nmovl %eax,%edi\nmovl $60,%eax\nsyscall\n.size _start,.-_start\n')
            def target(pad):
                prefix='endbr64' if pad else '.byte 0x0f,0x1f,0x40,0'
                asm('edit',f'.section .text.target,"ax"\n.globl target\n.type target,@function\ntarget:{prefix}\nret\n.size target,.-target\n')
            flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','fixed.o','edit.o']
            entry(False);target(False);run([BINARY,*flags,'-o','out'])
            before=(d/'out').read_bytes();old=(d/'cache.elf-reuse').read_bytes()
            generation=(d/'cache').read_bytes()[44:60]
            entry(True);log=run([BINARY,*flags,'-o','out'])
            self.assertNotIn('patch-link:',log)
            self.assertEqual(before,(d/'out').read_bytes())
            self.assertNotEqual(generation,(d/'cache').read_bytes()[44:60])
            (d/'cache.elf-reuse').write_bytes(old)
            target(True);log=run([BINARY,*flags,'-o','out'])
            self.assertIn('landing-pad facts',log)
            self.assertNotIn('patch-link:',log)
            run([CONTROL,*flags,'-o','scratch/control'],True)
            self.assertEqual((d/'out').read_bytes(),(d/'scratch/control').read_bytes())
            self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))


    def test_regular_and_thin_archives_with_long_member_names(self):
        for triple in ['x86_64-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu']:
            for thin in [False,True]:
                with self.subTest(triple=triple,thin=thin), tempfile.TemporaryDirectory(prefix='bald-endbr-archive-') as directory:
                    d=Path(directory);(d/'scratch').mkdir()
                    x64=triple.startswith('x86_64');kind='@function' if x64 else '%function'
                    pad='endbr64' if x64 else 'bti c';nop='.byte 0x90,0x90,0x90,0x90' if x64 else 'nop'
                    def run(args,fresh=False):
                        r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                        self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                    def asm(name,text):
                        (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
                    call='call edit\nmovl %eax,%edi\nmovl $60,%eax\nsyscall' if x64 else 'bl edit\nmov x8,#93\nsvc #0'
                    asm('fixed',f'.text\n.globl _start\n.type _start,{kind}\n_start:{pad}\n{call}\n.size _start,.-_start\n')
                    member='a_very_long_member_filename'
                    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','fixed.o','libedit.a']
                    for step in range(5):
                        prefix=pad if step in [0,1,3] else nop
                        result=f'movl ${step+7},%eax' if x64 else f'mov w0,#{step+7}'
                        asm(member,f'.section .text.edit,"ax"\n.globl edit\n.type edit,{kind}\nedit:{prefix}\n{result}\nret\n.size edit,.-edit\n')
                        run(['llvm-ar','rcsT' if thin else 'rcs','libedit.a',member+'.o'])
                        log=run([BINARY,*flags,'-o','out'])
                        if step:self.assertIn('patch-link:',log,(triple,thin,step,log))
                        run([CONTROL,*flags,'-o','scratch/control'],True)
                        self.assertEqual((d/'out').read_bytes(),(d/'scratch/control').read_bytes())
                        self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))


    def test_data_edits_leave_compressed_input_code_untouched(self):
        for triple in ['x86_64-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu']:
            with self.subTest(triple=triple), tempfile.TemporaryDirectory(prefix='bald-endbr-compressed-') as directory:
                d=Path(directory);(d/'scratch').mkdir();x64=triple.startswith('x86_64')
                kind='@function' if x64 else '%function';pad='endbr64' if x64 else 'bti c'
                nop=bytes.fromhex('0f1f4000' if x64 else '1f2003d5')
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
                call='call edit\nmovl %eax,%edi\nmovl $60,%eax\nsyscall' if x64 else 'bl edit\nmov x8,#93\nsvc #0'
                asm('fixed',f'.text\n.globl _start\n.type _start,{kind}\n_start:{pad}\n{call}\n.size _start,.-_start\n')
                flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','fixed.o','edit.o']
                for step in range(4):
                    asm('edit',f'.section .text.bundle,"ax"\n.globl edit\n.type edit,{kind}\nedit:{pad}\nret\n.size edit,.-edit\n.space 96,0\n.globl deep\n.type deep,{kind}\ndeep:{pad}\nret\n.size deep,.-deep\n.data\n.globl data\ndata:.long {step+7}\n')
                    compress_code(d/'edit.o')
                    log=run([BINARY,*flags,'-o','out'])
                    if step:
                        self.assertIn('patch-link:',log,(triple,step,log))
                        self.assertIn('landing-pads: checked 0 heads',log)
                    run([BINARY,*flags,'-o','scratch/out'],True)
                    self.assertEqual((d/'out').read_bytes(),(d/'scratch/out').read_bytes())
                    self.assertEqual(function_head(d/'out','deep'),nop)
                    self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))


    def test_partial_links_preserve_landing_pads_without_final_image_rewriting(self):
        for triple in ['x86_64-linux-gnu','i386-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu']:
            with self.subTest(triple=triple), tempfile.TemporaryDirectory(prefix='bald-endbr-partial-') as directory:
                d=Path(directory);(d/'scratch').mkdir();arm=triple.startswith('aarch64')
                kind='%function' if arm else '@function'
                pad='bti c' if arm else '.byte 0xf3,0x0f,0x1e,0xfa'
                raw=bytes.fromhex('5f2403d5' if arm else 'f30f1efa')
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-r','edit.o']
                for step in range(3):
                    result=f'mov w0,#{step+7}' if arm else f'movl ${step+7},%eax'
                    (d/'edit.s').write_text(f'.section .text.f,"ax"\n.globl f\n.type f,{kind}\nf:{pad}\n{result}\nret\n.size f,.-f\n')
                    run(['clang','-target',triple,'-c','edit.s','-o','edit.o'])
                    log=run([BINARY,*flags,'-o','out'])
                    if step:self.assertIn('patch-link:',log,(triple,step,log))
                    run([CONTROL,*flags,'-o','scratch/control'],True)
                    self.assertEqual((d/'out').read_bytes(),(d/'scratch/control').read_bytes())
                    self.assertEqual(function_head(d/'out','f'),raw)
                    self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))


    def test_renames_keep_placement_proofs_even_for_identical_weak_objects(self):
        for triple in ['x86_64-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu']:
            for duplicate in [False,True]:
                with self.subTest(triple=triple,duplicate=duplicate), tempfile.TemporaryDirectory(prefix='bald-endbr-rename-') as directory:
                    d=Path(directory);(d/'scratch').mkdir();x64=triple.startswith('x86_64')
                    kind='@function' if x64 else '%function';pad='endbr64' if x64 else 'bti c'
                    def run(args,fresh=False):
                        r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                        self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                    def asm(name,text,output=None):
                        (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',output or name+'.o'])
                    call='call edit\nmovl %eax,%edi\nmovl $60,%eax\nsyscall' if x64 else 'bl edit\nmov x8,#93\nsvc #0'
                    asm('fixed',f'.text\n.globl _start\n.type _start,{kind}\n_start:{pad}\n{call}\n.size _start,.-_start\n')
                    def edit(step,output):
                        value=f'movl ${step+7},%eax' if x64 else f'mov w0,#{step+7}'
                        weak='.weak edit\n' if duplicate else ''
                        asm('edit',f'.section .text.edit,"ax"\n.globl edit\n{weak}.type edit,{kind}\nedit:{pad}\n{value}\nret\n.size edit,.-edit\n',output)
                    edit(0,'aaaa.o')
                    if duplicate:(d/'bbbb.o').write_bytes((d/'aaaa.o').read_bytes())
                    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','fixed.o','aaaa.o',*(['bbbb.o'] if duplicate else [])]
                    run([BINARY,*flags,'-o','out'])
                    generation=(d/'cache').read_bytes()[44:60]
                    (d/'aaaa.o').rename(d/'peer.o');flags=[value if value!='aaaa.o' else 'peer.o' for value in flags]
                    self.assertIn('null-link:' if x64 else 'patch-link:',run([BINARY,*flags,'-o','out']))
                    run([CONTROL,*flags,'-o','scratch/control'],True)
                    self.assertEqual((d/'scratch/control').read_bytes(),(d/'out').read_bytes())
                    for step in [1,2,0,3]:
                        edit(step,'peer.o');log=run([BINARY,*flags,'-o','out'])
                        self.assertIn('patch-link:',log,(triple,duplicate,step,log))
                        run([CONTROL,*flags,'-o','scratch/control'],True)
                        self.assertEqual((d/'out').read_bytes(),(d/'scratch/control').read_bytes())
                        self.assertEqual(generation,(d/'cache').read_bytes()[44:60])
                        self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))

if __name__=='__main__':unittest.main()
