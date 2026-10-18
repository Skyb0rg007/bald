#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Run local GOT users with duplicate names, moved data and new references."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script

BINARY = str(Path(sys.argv.pop(1)).resolve())
argv = sys.argv;sys.argv = [__file__, BINARY]
checks = load_script('test-incremental-macho-chains.py');sys.argv = argv
audit = load_script('test-incremental-fallbacks.py')

class SlotTests(unittest.TestCase):
    def exercise(self, arch, chained, first, tlv=False):
        with tempfile.TemporaryDirectory(prefix='bald-local-slots-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args, fresh=False):
                p=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),
                                 RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=60)
                self.assertEqual(p.returncode,0,p.stderr.decode(errors='replace'))
                return p.stderr.decode(errors='replace')
            def compile_unit(name,source):
                (d/f'{name}.s').write_text(source)
                run(['clang','-target',f'{arch}-apple-macos13','-c',f'{name}.s','-o',f'{name}.o'])
            def unit(function,value,padding=0,used=True,renamed=False):
                name='_renamed' if renamed else '_local'
                if arch=='x86_64':
                    code=f'leaq {name}@GOTPCREL(%rip), %r11\nmovq (%r11), %r11\nmovl (%r11), %eax\n' if used else f'movl ${value}, %eax\n'
                else:
                    code=f'adrp x9, {name}@GOTPAGE\nldr x9, [x9, {name}@GOTPAGEOFF]\nldr w0, [x9]\n' if used else f'mov w0, #{value}\n'
                if tlv:
                    if arch=='x86_64':
                        code=f'movq {name}@TLVP(%rip),%r11\nleaq _check_{function}(%rip),%rax\ncmpq (%rax),%r11\njne 1f\nmovl ${value},%eax\nret\n1:movl $-1,%eax\n' if used else f'movl ${value},%eax\n'
                    else:
                        code=f'adrp x9,{name}@TLVPPAGE\nldr x9,[x9,{name}@TLVPPAGEOFF]\nadrp x10,_check_{function}@PAGE\nldr x10,[x10,_check_{function}@PAGEOFF]\ncmp x9,x10\nb.ne 1f\nmov w0,#{value}\nret\n1:mov w0,#-1\n' if used else f'mov w0,#{value}\n'
                    return f'.text\n.globl _{function}\n_{function}:\n{code}ret\nbootstrap_{function}:ret\n.data\n.p2align 3\n.globl _check_{function}\n_check_{function}:.quad {name}\n.space {padding},0x55\n.section __DATA,__thread_data,thread_local_regular\n_storage:.long {value}\n.section __DATA,__thread_vars,thread_local_variables\n.p2align 3\n{name}:.quad bootstrap_{function},0,_storage\n.subsections_via_symbols\n'
                return f'.text\n.globl _{function}\n_{function}:\n{code}ret\n.data\n.p2align 3\n{name}: .quad {value}\n.space {padding},0x55\n.subsections_via_symbols\n'
            entry='callq _run\npushq %rax\ncallq _other\npopq %rcx\naddl %ecx, %eax\nret\n' if arch=='x86_64' else 'stp x19,x30,[sp,#-16]!\nbl _run\nmov w19,w0\nbl _other\nadd w0,w0,w19\nldp x19,x30,[sp],#16\nret\n'
            compile_unit('entry','.text\n.globl _entry\n_entry:\n'+entry+'.subsections_via_symbols\n')
            compile_unit('b',unit('other',31))
            flags=[BINARY,'--no-fork','--threads=1','--incremental','--stats','-arch',arch,
                   '-platform_version','macos','13','13','-dylib','-install_name','/slots.dylib',
                   '-adhoc_codesign',*([] if chained else ['-no_fixup_chains']),'entry.o','a.o','b.o']
            for step,padding in enumerate([0,160,400,0,300,0,500,0]):
                used=not(first and step==0) and step!=5
                compile_unit('a',unit('run',7+step,padding,used,step in [3,4]))
                log=run([*flags,'-o','out']);run([*flags,'-o','scratch/out'],True)
                if step:self.assertIn('patch-link:',log)
                for output in [d/'out',d/'scratch/out']:
                    image=bytearray(output.read_bytes());checks.verify_signature(image)
                    if chained:
                        pointers,_=checks.decoded_chains(image)
                        for address,meaning in pointers.items():
                            self.assertEqual(meaning[0],'rebase')
                            struct.pack_into('<Q',image,checks.file_offset(image,address),meaning[1])
                    loaded=output.with_name('loaded');loaded.write_bytes(image)
                    self.assertEqual(audit.native_run(loaded,audit.Target('slots','macho','',arch),'llvm-nm'),38+step)
                self.assertIn('null-link:',run([*flags,'-o','out']))
    def test_local_tlv_slots(self):
        for arch in ['x86_64','arm64']:
            for chained in [False,True]:
                for first in [False,True]:
                    with self.subTest(arch=arch,chained=chained,first=first):self.exercise(arch,chained,first,True)
    def test_local_slots(self):
        for arch in ['x86_64','arm64']:
            for chained in [False,True]:
                for first in [False,True]:
                    with self.subTest(arch=arch,chained=chained,first=first):self.exercise(arch,chained,first)

class TlvTests(unittest.TestCase):
    def exercise(self, arch, chained, also_got):
        with tempfile.TemporaryDirectory(prefix='bald-tlv-slots-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args, fresh=False):
                p=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=60)
                self.assertEqual(p.returncode,0,p.stderr.decode(errors='replace'))
                return p.stderr.decode(errors='replace')
            def compile_unit(name, source):
                (d/f'{name}.s').write_text(source)
                run(['clang','-target',f'{arch}-apple-macos13','-c',f'{name}.s','-o',f'{name}.o'])
            (d/'provider.c').write_text('__thread int tls0=7; __thread int tls1=31; void *_tlv_bootstrap(void *p){return p;}')
            run(['clang','-target',f'{arch}-apple-macos13','-O1','-c','provider.c','-o','provider.o'])
            provider=[BINARY,'--no-fork','-arch',arch,'-platform_version','macos','13','13','-dylib']
            run([*provider,'-install_name','/provider.dylib','provider.o','-o','provider.dylib'],True)
            compile_unit('entry','.text\n.globl _entry\n_entry: '+('jmp' if arch=='x86_64' else 'b')+' _run\n.data\n.p2align 3\n.globl _expected0,_expected1\n_expected0: .quad _tls0\n_expected1: .quad _tls1\n.subsections_via_symbols\n')
            flags=[BINARY,'--no-fork','--threads=1','--incremental','--stats','-arch',arch,'-platform_version','macos','13','13','-dylib','-install_name','/tlv.dylib','-adhoc_codesign',*([] if chained else ['-no_fixup_chains']),'entry.o','edit.o','provider.dylib']
            for step in range(8):
                target=step%2; name=f'_tls{target}'; expected=f'_expected{target}'
                if arch=='x86_64':
                    body=f'movq {name}@TLVP(%rip), %rax\ncmpq {expected}(%rip), %rax\nsete %al\nmovzbl %al,%eax\n'
                    if also_got:body+=f'movq {name}@GOTPCREL(%rip),%r11\ncmpq {expected}(%rip),%r11\nsete %cl\nandb %cl,%al\n'
                    if step in [0,6]:body='movl $1,%eax\n'
                else:
                    body=f'adrp x0,{name}@TLVPPAGE\nldr x0,[x0,{name}@TLVPPAGEOFF]\nadrp x1,{expected}@PAGE\nldr x1,[x1,{expected}@PAGEOFF]\ncmp x0,x1\ncset w0,eq\n'
                    if also_got:body+=f'adrp x9,{name}@GOTPAGE\nldr x9,[x9,{name}@GOTPAGEOFF]\ncmp x9,x1\ncset w9,eq\nand w0,w0,w9\n'
                    if step in [0,6]:body='mov w0,#1\n'
                compile_unit('edit','.text\n.globl _run\n_run:\n'+body+'ret\n.subsections_via_symbols\n')
                log=run([*flags,'-o','out']);run([*flags,'-o','scratch/out'],True)
                if step:self.assertIn('patch-link:',log)
                for output in [d/'out',d/'scratch/out']:
                    image=bytearray(output.read_bytes());checks.verify_signature(image)
                    if chained:
                        pointers,_=checks.decoded_chains(image)
                        for address,meaning in pointers.items():
                            value=meaning[1] if meaning[0]=='rebase' else {'_tls0':0x60000000,'_tls1':0x60001000}[meaning[1]]+meaning[4]
                            struct.pack_into('<Q',image,checks.file_offset(image,address),value)
                    else:
                        table=subprocess.check_output(['llvm-objdump','--macho','--bind',str(output)]).decode()
                        for line in table.splitlines():
                            words=line.split()
                            if len(words)>=7 and words[2].startswith('0x'):
                                value={'_tls0':0x60000000,'_tls1':0x60001000}[words[-1]]+int(words[4])
                                struct.pack_into('<Q',image,checks.file_offset(image,int(words[2],16)),value)
                    loaded=output.with_name('loaded');loaded.write_bytes(image)
                    self.assertEqual(audit.native_run(loaded,audit.Target('tlv','macho','',arch),'llvm-nm'),1)
                self.assertIn('null-link:',run([*flags,'-o','out']))
    def test_first_and_mixed_tlv_slots(self):
        for arch in ['x86_64','arm64']:
            for chained in [False,True]:
                for got in [False,True]:
                    with self.subTest(arch=arch,chained=chained,got=got):self.exercise(arch,chained,got)

class ObjcTests(unittest.TestCase):
    def exercise(self, arch, chained, first_root, existing, aligned, archive=False):
        with tempfile.TemporaryDirectory(prefix='bald-objc-slots-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args, fresh=False):
                p=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=60)
                self.assertEqual(p.returncode,0,p.stderr.decode(errors='replace'))
                return p.stderr.decode(errors='replace')
            def compile_unit(name, source):
                (d/f'{name}.s').write_text(source)
                run(['clang','-target',f'{arch}-apple-macos13','-c',f'{name}.s','-o',f'{name}.o'])
            root_code='movzbl (%rsi),%eax\nret\n' if arch=='x86_64' else 'ldrb w0,[x1]\nret\n'
            compile_unit('provider','.text\n.globl _objc_msgSend\n_objc_msgSend:\n'+root_code)
            run([BINARY,'--no-fork','-arch',arch,'-platform_version','macos','13','13','-dylib','-install_name','/objc-provider.dylib','provider.o','-o','provider.dylib'],True)
            branch='jmp' if arch=='x86_64' else 'b'
            entry='.text\n.globl _entry\n_entry: '+branch+' _run\n'
            if not first_root:entry+='_hold_root: '+branch+' _objc_msgSend\n'
            if existing:
                entry+='.section __TEXT,__objc_methname,cstring_literals\nLkept: .asciz "kept"\n.section __DATA,__objc_selrefs,literal_pointers,no_dead_strip\n.p2align '+str(4 if aligned else 3)+'\n.globl _kept_ref\n_kept_ref:.quad Lkept\n.section __DATA,__objc_imageinfo,regular,no_dead_strip\n.long 0,0\n'
            if aligned:entry+='.text\nLkept_stub: '+branch+' "_objc_msgSend$retained"\n'
            compile_unit('entry',entry+'.subsections_via_symbols\n')
            flags=[BINARY,'--no-fork','--threads=1','--incremental','--stats','-arch',arch,'-platform_version','macos','13','13','-dylib','-install_name','/objc.dylib','-adhoc_codesign',*([] if chained else ['-no_fixup_chains']),'entry.o','libedit.a' if archive else 'edit.o','provider.dylib']
            selectors=['alpha','beta:','gamma','deltaLongSelector'+('x'*120),'epsilon','zeta']
            retained=[];kept_address=None
            for step in range(8):
                if step and len(retained)<len(selectors):retained.append(selectors[len(retained)])
                current=retained[-1] if retained else None
                call='callq' if arch=='x86_64' else 'bl'
                body='movl $97,%eax\n' if arch=='x86_64' else 'mov w0,#97\n'
                if current:
                    body=call+' "_objc_msgSend$'+current+'"\n'
                    if arch!='x86_64':body='stp x29,x30,[sp,#-16]!\n'+body+'ldp x29,x30,[sp],#16\n'
                body+='ret\nLhold_selectors:\n'+''.join(call+' "_objc_msgSend$'+name+'"\n' for name in retained)+'ret\n'
                if archive and step:
                    compile_unit('added','.text\n.globl _added\n_added:\n'+body+'.subsections_via_symbols\n')
                    compile_unit('edit','.text\n.globl _run\n_run: '+branch+' _added\n.subsections_via_symbols\n')
                else:compile_unit('edit','.text\n.globl _run\n_run:\n'+body+'.subsections_via_symbols\n')
                if archive:run(['llvm-ar','rcs','libedit.a','edit.o',*(['added.o'] if step else [])])
                log=run([*flags,'-o','out']);run([*flags,'-o','scratch/out'],True)
                if step:self.assertTrue('patch-link:' in log or step==7 and 'null-link:' in log,log)
                for output in [d/'out',d/'scratch/out']:
                    image=bytearray(output.read_bytes());checks.verify_signature(image)
                    section_rows=list(checks.sections(image));syms=checks.symbols(image)
                    if output==d/'out' and existing:
                        if kept_address is None:kept_address=syms['_kept_ref']
                        self.assertEqual(syms['_kept_ref'],kept_address)
                    const=next(at for name,at in section_rows if name=='__const' and image[at+16:at+32].split(b'\0')[0]==b'__TEXT')
                    root=checks.u64(image,const+32)+checks.u64(image,const+40)-64
                    machine_code=bytes.fromhex('0fb606c3') if arch=='x86_64' else bytes.fromhex('20004039c0035fd6')
                    root_at=checks.file_offset(image,root);image[root_at:root_at+len(machine_code)]=machine_code
                    if chained:
                        pointers,_=checks.decoded_chains(image)
                        for address,meaning in pointers.items():
                            if meaning[0]=='rebase':value=meaning[1]
                            else:
                                self.assertEqual(meaning[1],'_objc_msgSend');value=root+meaning[4]
                            struct.pack_into('<Q',image,checks.file_offset(image,address),value)
                    else:
                        table=subprocess.check_output(['llvm-objdump','--macho','--bind',str(output)]).decode()
                        for line in table.splitlines():
                            words=line.split()
                            if len(words)>=7 and words[2].startswith('0x'):
                                self.assertEqual(words[-1],'_objc_msgSend')
                                struct.pack_into('<Q',image,checks.file_offset(image,int(words[2],16)),root+int(words[4]))
                    if retained or existing:
                        refs=dict(section_rows)['__objc_selrefs']
                        address,size=checks.u64(image,refs+32),checks.u64(image,refs+40)
                        self.assertEqual(address%(16 if aligned else 8),0)
                        allowed=set(retained)|({'kept'} if existing else set())|({'retained'} if aligned else set())
                        for offset in range(0,size,8):
                            target=checks.u64(image,checks.file_offset(image,address+offset));at=checks.file_offset(image,target)
                            self.assertIn(image[at:image.index(0,at)].decode(),allowed)
                        info=dict(section_rows)['__objc_imageinfo'];self.assertEqual(checks.u64(image,info+40),8)
                    # Pseudo-selector imports must never appear as dyld lookups.
                    self.assertFalse(any(name.startswith('_objc_msgSend$') for name in syms))
                    loaded=output.with_name('loaded');loaded.write_bytes(image)
                    self.assertEqual(audit.native_run(loaded,audit.Target('objc','macho','',arch),'llvm-nm'),ord(current[0]) if current else 97)
                self.assertIn('null-link:',run([*flags,'-o','out']))
    def test_new_selector_stubs(self):
        for arch in ['x86_64','arm64']:
            for chained in [False,True]:
                for first in [False,True]:
                    for existing,aligned in [(False,False),(True,False),(True,True)]:
                        with self.subTest(arch=arch,chained=chained,first=first,existing=existing,aligned=aligned):self.exercise(arch,chained,first,existing,aligned)


    def test_new_archive_member_selectors(self):
        for arch in ['x86_64','arm64']:
            for chained in [False,True]:
                with self.subTest(arch=arch,chained=chained):
                    self.exercise(arch,chained,True,False,False,archive=True)


if __name__ == '__main__':unittest.main()
