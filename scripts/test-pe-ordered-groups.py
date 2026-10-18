#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""TLS templates and callback arrays keep their semantic order after edits."""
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

class OrderedGroups(unittest.TestCase):
    def test_tls_and_callback_offsets_replay_unchanged_consumers(self):
        self.exercise('combined')

    def test_tls_only_growth_preserves_callback_geometry(self):
        self.exercise('tls')

    def test_callback_only_growth_preserves_tls_geometry(self):
        self.exercise('callbacks')

    def test_body_only_edits_reuse_ordered_geometry(self):
        self.exercise('body')

    def test_callback_storage_survives_repeated_growth_and_shrink(self):
        self.exercise('callbacks', steps=48)

    def exercise(self, kind, steps=8):
        for arch in ['i686','x86_64','aarch64']:
            with self.subTest(arch=arch),tempfile.TemporaryDirectory(prefix='bald-pe-ordered-') as directory:
                d=Path(directory);(d/'scratch').mkdir();x86=arch=='i686';arm=arch=='aarch64';pre='_' if x86 else '';word='.long' if x86 else '.quad';width=4 if x86 else 8
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',arch+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
                def callback(name,tag,padding=0):
                    if arm:
                        code=f'cmp w1,#1\nb.ne 1f\nadrp x2,{pre}observed\nldr w0,[x2,:lo12:{pre}observed]\nmov w3,#10\nmul w0,w0,w3\nadd w0,w0,#{tag}\nstr w0,[x2,:lo12:{pre}observed]\n1:ret'
                    else:
                        obs=pre+'observed'+('' if x86 else '(%rip)')
                        code=('cmpl $1,8(%esp)' if x86 else 'cmpl $1,%edx')+f'\njne 1f\nimull $10,{obs},%eax\naddl ${tag},%eax\nmovl %eax,{obs}\n1:'+('retl $12' if x86 else 'ret')
                    return f'.section .text${name},"xr"\n.globl {pre}{name}\n{pre}{name}:\n.rept {padding}\nnop\n.endr\n'+code+'\n'
                if arm:
                    code=f'ldr x2,[x18,#0x58]\nadrp x3,{pre}tls_index\nldr w3,[x3,:lo12:{pre}tls_index]\nldr x2,[x2,x3,lsl #3]\nadrp x3,offsets\nadd x3,x3,:lo12:offsets\nldr w4,[x3]\nldr w0,[x2,x4]\nldr w4,[x3,#4]\nldr w4,[x2,x4]\nadd w0,w0,w4\nadrp x3,{pre}observed\nldr w4,[x3,:lo12:{pre}observed]\nadd w0,w0,w4\nret'
                else:
                    code=('movl %fs:0x2c,%ecx\n' if x86 else 'movq %gs:0x58,%rcx\n')+f'movl {pre}tls_index'+('' if x86 else '(%rip)')+',%edx\n'+('movl (%ecx,%edx,4),%ecx\n' if x86 else 'movq (%rcx,%rdx,8),%rcx\n')+f'.byte 0x8b,0x81\n.secrel32 {pre}foo\n.byte 0x03,0x81\n.secrel32 {pre}bar\naddl {pre}observed'+('' if x86 else '(%rip)')+',%eax\nret'
                asm('fixed',f'.text\n.globl {pre}entry\n{pre}entry:{code}\n.data\n.globl {pre}observed,{pre}tls_index\n{pre}observed:.long 0\n{pre}tls_index:.long 0\n.section .rdata$offsets,"dr"\noffsets:.secrel32 {pre}foo\n.secrel32 {pre}bar\n.section .tls$AAA,"dw"\n.p2align 4\n.globl {pre}tls_start\n{pre}tls_start:\n.section .tls$ZZZ,"dw"\n.globl {pre}tls_end\n{pre}tls_end:\n.section .CRT$XLA,"dr"\n.p2align {2 if x86 else 3}\ncallbacks:{word} 0\n.section .CRT$XLZ,"dr"\n{word} 0\n.section .rdata$tls,"dr"\n.p2align {2 if x86 else 3}\n.globl {pre}_tls_used\n{pre}_tls_used:{word} {pre}tls_start,{pre}tls_end,{pre}tls_index,callbacks+{width}\n.long 0,0\n')
                asm('peer',callback('callback_b',2)+f'.section .tls$N,"dw"\n.p2align 2\n.globl {pre}bar\n{pre}bar:.long 40\n.section .CRT$XLD,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_b\n')
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','fixed.obj','edit.obj','peer.obj']
                for step in range(steps):
                    extra=kind in ['combined','callbacks'] and step%3==1;late=kind in ['combined','callbacks'] and step%3==2
                    extra_tls=kind in ['combined','tls'] and step%3==1
                    tls_step=step if kind in ['combined','tls'] else 0
                    callback_step=step if kind!='tls' else 0
                    text=callback('callback_a',callback_step+1,callback_step*8)+callback('callback_extra',8)+callback('callback_late',9)
                    text+=f'.section .tls$M,"dw"\n.p2align {2+tls_step%3}\n.globl {pre}foo\n{pre}foo:.long {100+step}\n.zero {8*(tls_step%4)}\n.section .CRT$XLC,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_a\n'
                    if extra_tls:text+='.section .tls$L,"dw"\n.long 7\n'
                    if extra:text+=f'.section .CRT$XLB,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_extra\n'
                    if late:text+=f'.section .CRT$XLY,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_late\n'
                    asm('edit',text)
                    log=run([BINARY,*flags,'/out:out.exe'])
                    if step:self.assertIn('patch-link:',log,(arch,step,log))
                    run([CONTROL,*flags,'/out:scratch/control.exe'],True)
                    tags=([8] if extra else [])+[callback_step+1,2]+([9] if late else [])
                    value=0
                    for tag in tags:value=value*10+tag
                    for path in [d/'out.exe',d/'scratch/control.exe']:
                        for rebased in [False,True]:
                            result=pe.run(path,relocate=rebased);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,140+step+value,result)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

if __name__=='__main__':unittest.main()
