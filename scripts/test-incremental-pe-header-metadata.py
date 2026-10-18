#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Header-owned PE metadata follows contribution edits and fresh-link semantics."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script
pe=load_script('pe-emulate.py')
BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())

def body(image,rva,size):
    section=next(s for s in image.sections if s.rva<=rva and rva+size<=s.rva+len(s.raw))
    return section.raw[rva-section.rva:rva-section.rva+size]

class Headers(unittest.TestCase):
    def exercise(self,tls,dependent=False,presence=False,fixed=False):
        for triple in ['x86_64-pc-windows-msvc','i686-pc-windows-msvc','aarch64-pc-windows-msvc']:
            with self.subTest(triple=triple,tls=tls),tempfile.TemporaryDirectory(prefix='bald-pe-header-') as directory:
                d=Path(directory);(d/'scratch').mkdir();i386=triple.startswith('i686');arm=triple.startswith('aarch64');prefix='_' if i386 else '';word='.long' if i386 else '.quad';width=4 if i386 else 8
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',triple,'-c',name+'.s','-o',name+'.obj'])
                entry=(f'adrp x1,{prefix}observed\nldr w0,[x1,:lo12:{prefix}observed]\nret' if arm else f'movl {prefix}observed'+('' if i386 else '(%rip)')+',%eax\nret') if tls else ('mov w0,#7\nret' if arm else 'movl $7,%eax\nret')
                if tls:
                    if arm:entry=entry.removesuffix('ret')+f'ldr x2,[x18,#0x58]\nadrp x3,{prefix}tls_index\nldr w3,[x3,:lo12:{prefix}tls_index]\nldr x2,[x2,x3,lsl #3]\nadrp x3,tls_offset\nldr w3,[x3,:lo12:tls_offset]\nldr w3,[x2,x3]\nadd w0,w0,w3\nret\n.section .rdata$offset,"dr"\ntls_offset:.secrel32 {prefix}tls_start\n.text\n'
                    else:entry=entry.removesuffix('ret')+('movl %fs:0x2c,%ecx\n' if i386 else 'movq %gs:0x58,%rcx\n')+f'movl {prefix}tls_index'+('' if i386 else '(%rip)')+',%edx\n'+('movl (%ecx,%edx,4),%ecx\n' if i386 else 'movq (%rcx,%rdx,8),%rcx\n')+f'.byte 0x03,0x81\n.secrel32 {prefix}tls_start\nret\n'
                asm('fixed',f'.text\n.globl {prefix}entry\n{prefix}entry:{entry}\n.data\nfixed_address:{word} {prefix}entry\n')
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','fixed.obj','edit.obj']
                if dependent:flags+=['/dependentloadflag:0x1234']
                for step,size in enumerate([48,56,80,48,96,56,64] if dependent else [64,72,80,64,96,72,64]):
                    present=not presence or step not in [0,3,6]
                    if tls:
                        extra=not fixed and (step%2)==1
                        second=(f'cmp w1,#1\nb.ne 1f\nadrp x2,{prefix}observed\nldr w0,[x2,:lo12:{prefix}observed]\nadd w0,w0,#100\nstr w0,[x2,:lo12:{prefix}observed]\n1:ret' if arm else (f'cmpl $1,8(%esp)\njne 1f\naddl $100,{prefix}observed\n1:retl $12' if i386 else f'cmpl $1,%edx\njne 1f\naddl $100,{prefix}observed(%rip)\n1:ret'))
                        cb=(f'cmp w1,#1\nb.ne 1f\nadrp x2,{prefix}observed\nmov w0,#{step+7}\nstr w0,[x2,:lo12:{prefix}observed]\n1:ret' if arm else (f'cmpl $1,8(%esp)\njne 1f\nmovl ${step+7},{prefix}observed\n1:retl $12' if i386 else f'cmpl $1,%edx\njne 1f\nmovl ${step+7},{prefix}observed(%rip)\n1:ret'))
                        text=f'.text\ncallback:{cb}\nsecond:{second}\n.data\n.globl {prefix}observed\n{prefix}observed:.long 0\n.globl {prefix}tls_index\n{prefix}tls_index:.long 0\n.section .tls,"dw"\n.p2align { 4 if fixed else [4,5,3][step%3] }\n.globl {prefix}tls_start\n{prefix}tls_start:.long {42 if fixed else 42+step}\n.zero {0 if fixed else 4*(step%3)}\ntls_end:\n.section .rdata$callbacks,"dr"\n.p2align {2 if i386 else 3}\ncallbacks:{word} callback,{('second,' if extra else '')}0\n.section .rdata$tls,"dr"\n.p2align {2 if i386 else 3}\n.zero {0 if fixed else 8*(step%3)}\n.globl {prefix}_tls_used\n{prefix}_tls_used:{word} {prefix}tls_start,tls_end,{prefix}tls_index,callbacks\n.long {size-64},{step&3}\n'
                    else:
                        text=f'.section .rdata$config,"dr"\n.p2align 3\n.zero {0 if fixed else 8*(step%3)}\n.globl {prefix}_load_config_used\n{prefix}_load_config_used:.long {size}\n.zero {size-4}\n'
                    if fixed and not tls:text+=f'.zero {96-size}\n'
                    if not tls:
                        text=(text if present else '')+f'.data\n.globl {prefix}witness\n{prefix}witness:.long 0\n'
                    asm('edit',text)
                    log=run([BINARY,*flags,'/out:out.exe'])
                    if step:self.assertIn('patch-link:',log,(triple,tls,step,log))
                    freshlog=run([CONTROL,*flags,'/out:scratch/control.exe'],True)
                    diagnostic=lambda log:[line.split('warning:',1)[1] for line in log.splitlines() if 'warning:' in line and ('DependentLoadFlags' in line or 'dependentloadflag' in line)]
                    self.assertEqual(diagnostic(log),diagnostic(freshlog))
                    current=pe.parse((d/'out.exe').read_bytes());full=pe.parse((d/'scratch/control.exe').read_bytes());index=9 if tls else 10
                    crva,csize=current.directory(index);frva,fsize=full.directory(index)
                    self.assertEqual(csize,fsize)
                    if tls:
                        self.assertEqual(csize,24 if i386 else 40)
                        self.assertEqual(body(current,crva+4*width,8),body(full,frva+4*width,8))
                    elif not present:self.assertEqual((crva,csize),(0,0))
                    else:
                        self.assertEqual(csize,size);self.assertEqual(struct.unpack('<I',body(current,crva,4))[0],size)
                        if dependent and size >= (0x38 if i386 else 0x50):self.assertEqual(struct.unpack('<H',body(current,crva+(0x36 if i386 else 0x4e),2))[0],0x1234)
                    for relocate in [False,True]:
                        actual=pe.run(d/'out.exe',relocate=relocate);expected=pe.run(d/'scratch/control.exe',relocate=relocate)
                        self.assertIsNone(actual.fault,actual);self.assertIsNone(expected.fault,expected)
                        self.assertEqual(actual.exit_code,expected.exit_code)
                        self.assertEqual(actual.exit_code,49+(step if fixed else 2*step)+(100 if extra else 0) if tls else 7)
                    if dependent and step==0:old_warnings=(d/'cache.pe-warnings').read_bytes()
                    if dependent and step==2:(d/'cache.pe-warnings').write_bytes(old_warnings)
                    nulllog=run([BINARY,*flags,'/out:out.exe'])
                    self.assertIn('null-link:',nulllog);self.assertEqual(diagnostic(nulllog),diagnostic(freshlog))

    def test_fixed_tls_metadata(self):self.exercise(True,fixed=True)
    def test_fixed_dependent_flags(self):self.exercise(False,True,fixed=True)

    def test_load_configuration_size(self):self.exercise(False)
    def test_tls_directory_fields_and_callbacks(self):self.exercise(True)
    def test_dependent_load_flags_and_warning_transitions(self):self.exercise(False,True)
    def test_directory_introduction_and_retirement(self):self.exercise(False,True,True)

if __name__=='__main__':unittest.main()
