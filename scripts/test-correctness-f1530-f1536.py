#!/usr/bin/env python3
"""Real-object regressions for the frozen third seven open findings."""
from pathlib import Path
import os
import sys
import unittest
from correctness_completion_support import Audit, elf
Audit.binary = Path(sys.argv.pop(1)).resolve()

class ThirdSeven(Audit):
    def image(self, flavor, objects, flags=(), reference=False):
        result, image = self.link(flavor, objects, flags, reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def test_f1536_dangling_output(self):
        obj = self.obj('main', '.globl _start\n_start: ret\n')
        for flavor in ('bald', 'ld.lld'):
            for cache in (False, True):
                out = self.root/'out'; real = self.root/'real'
                out.unlink(missing_ok=True); real.unlink(missing_ok=True)
                out.symlink_to('real')
                result = self.tool([self.root/flavor, '--no-fork', obj, '-o', out], cache=cache)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(out.is_symlink(), flavor == 'bald')
                self.assertEqual(out.read_bytes()[:4], b'\x7fELF')

    def test_f1536_macho_dangling(self):
        obj=self.obj('main', '.globl _main\n_main: ret\n',target='x86_64-apple-darwin')
        expected=None
        for cache in (False,True):
            out=self.root/'out'; out.unlink(missing_ok=True); (self.root/'missing').unlink(missing_ok=True); out.symlink_to('missing')
            result=self.tool([self.root/'ld64.lld','--no-fork','-static','-e','_main','-arch','x86_64','-platform_version','macos','11.0','11.0',obj,'-o',out],cache=cache)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            if expected is None: expected=out.is_symlink()
            self.assertEqual(out.is_symlink(),expected)
            self.assertEqual(out.read_bytes()[:4],bytes.fromhex('cffaedfe'))

    def test_f1535_merge_contracts(self):
        for empty in (True, False):
            obj = self.obj('merge', '.section .data.ws,"awMS",@progbits,1\n'+('' if empty else '.asciz "same"\n')+'.text\n.globl _start\n_start: ret\n')
            for flags in ([], ['-O0'], ['-r'], ['-r','-O0']):
                for reference in (True, False):
                    result, _ = self.link('ld.lld', [obj], flags, reference=reference)
                    self.assertEqual(result.returncode == 0, empty or flags == ['-O0'], result.stderr.decode())
        obj = self.obj('order', '.section .rodata.s,"aMS",@progbits,1\nst: .asciz "x"\n.section .meta,"ao",@progbits,.rodata.s\n.quad st\n.text\n.globl _start\n_start: ret\n')
        self.image('ld.lld', [obj], ['-O0'])

    def test_f1535_unmerged_writable_runtime(self):
        obj=self.obj('write','.section .data.ws,"awMS",@progbits,1\nw1: .asciz "same"\nw2: .asciz "same"\n.text\n.globl _start\n_start: lea w1(%rip),%rax; lea w2(%rip),%rcx; movb $88,(%rax); movzbl (%rcx),%edi; mov $60,%eax; syscall\n')
        for reference in (True,False):
            image=self.image('ld.lld',[obj],['-O0'],reference)
            self.assertEqual(self.tool([image]).returncode,115)
        import struct
        data=bytearray(obj.read_bytes()); shoff=struct.unpack_from('<Q',data,40)[0]
        count=struct.unpack_from('<H',data,60)[0]
        for index in range(count):
            flags=struct.unpack_from('<Q',data,shoff+index*64+8)[0]
            if flags & 0x11 == 0x11: struct.pack_into('<Q',data,shoff+index*64+56,0)
        obj.write_bytes(data)
        for reference in (True,False):
            image=self.image('ld.lld',[obj],reference=reference)
            self.assertEqual(self.tool([image]).returncode,115)

    def test_f1532_rwx_order(self):
        obj = self.obj('rwx', '.section .text.patch,"awx",@progbits\n.globl _start\n_start: nop\n.data\n.quad 7\n', target='aarch64-linux-gnu')
        for reference in (True, False):
            image = self.image('ld.lld', [obj], reference=reference)
            sections = elf(image)['sections']
            self.assertLess(sections['.text'][0][3], sections['.data'][0][3])

    def test_f1533_script_merge_gc(self):
        for flavor in ('bald', 'ld.lld'):
            for keep in (False, True):
                obj = self.obj('dead', '.globl _start\n.text\n_start: ret\n.section .rodata.str1.1,"aMS",@progbits,1\n.asciz "deadstring"\n.section .rodata.cst8,"aM",@progbits,8\n.quad 7\n')
                script = self.root/'s.lds'
                pattern = 'KEEP(*(.rodata*))' if keep else '*(.rodata*)'
                script.write_text('ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text*) } .rodata : { '+pattern+' } }')
                for reference in (True, False):
                    image = self.image(flavor,[obj],['--gc-sections','-T',script],reference)
                    self.assertEqual(b'deadstring' in image.read_bytes(), keep)
        obj = self.obj('pieces', '.globl _start\n.text\n_start: lea live(%rip),%rax\nmovzbl (%rax),%edi\nmov $60,%eax\nsyscall\n.section .rodata.str1.1,"aMS",@progbits,1\n.asciz "deadstring"\nlive: .asciz "live"\n.section .rodata.str.dead,"aMS",@progbits,1\n.asciz "WHOLE_DEAD_MERGE_MUST_DIE"\n')
        # Separate RX and R LOADs must not share a page: the later R mapping
        # otherwise removes execute permission from _start in both linkers.
        script.write_text('ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text*) } . = ALIGN(0x1000); .rodata : { *(.rodata*) } }')
        for flavor in ('bald', 'ld.lld'):
            for reference in (True, False):
                image = self.image(flavor,[obj],['--gc-sections','-T',script],reference)
                # Bald follows GNU's whole-section GC in both personalities;
                # LLD alone collects pieces within a live merge section.
                data = image.read_bytes()
                self.assertEqual(b'deadstring' in data, flavor == 'bald' or not reference)
                self.assertNotIn(b'WHOLE_DEAD_MERGE_MUST_DIE', data)
                self.assertIn(b'live\0', data)
                self.assertEqual(self.tool([image]).returncode,108)

    def test_f1534_memory_counter(self):
        obj = self.obj('memory', '.globl _start\n.text\n_start: ret\n.section .rodata,"a"\n.quad 1,2\n.data\n.quad 3\n')
        script = self.root/'s.lds'
        for kind in ('COPY','INFO','OVERLAY','DSECT'):
            for contents in ('*(.rodata)', '. = . + 16;'):
                script.write_text('MEMORY { FLASH (rx) : ORIGIN = 0x10000, LENGTH = 64K RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 16K } SECTIONS { .text : { *(.text) } > FLASH .cfg ('+kind+') : { '+contents+' } > RAM .data : { *(.data) } > RAM AT> FLASH }')
                addresses=[]
                for reference in (True,False):
                    image=self.image('bald',[obj],['-T',script],reference)
                    addresses.append(elf(image)['sections']['.data'][0][3])
                self.assertEqual(*addresses)

    def test_f1530_dropped_weak_provider(self):
        a=self.obj('a','.data\n.globl s0\ns0: .quad 30\n')
        b=self.obj('b','.data\n.globl s0,bfn\ns0: .quad 50\nbfn: .quad 1\n')
        self.checked(['ld','-shared',a,'-soname','libA.so','-o',self.root/'libA.so'])
        self.checked(['ld','-shared',b,'-soname','libB.so','-o',self.root/'libB.so'])
        main=self.obj('main','.weak s0\n.globl _start\n.text\n_start: mov ptr(%rip),%rax\nxor %edi,%edi\ntest %rax,%rax\njz 1f\nmov (%rax),%rdi\n1: mov $60,%eax\nsyscall\n.data\nptr: .quad s0\n.quad bfn\n')
        for pie in (False,True):
            flags=['-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root,*(['-pie'] if pie else [])]
            for reference in (True,False):
                image=self.image('ld.lld',[main,'--as-needed',self.root/'libA.so',self.root/'libB.so'],flags,reference)
                self.assertEqual(self.tool([image]).returncode,50 if pie else 0)

    def test_f1531_group_common(self):
        lib=self.obj('lib','.data\n.globl s1\ns1: .quad 11\n')
        self.checked(['ld','-shared',lib,'-soname','libS.so','-o',self.root/'libS.so'])
        common=self.obj('common','.comm s1,8,8\n')
        main=self.obj('main','.weak s1\n.globl _start\n.text\n_start: mov ptr(%rip),%rax\nmov (%rax),%rdi\nmov $60,%eax\nsyscall\n.data\nptr: .quad s1\n')
        for grouped in (False,True):
            objects=[main,'--as-needed',*(['--start-group'] if grouped else []),self.root/'libS.so',common,*(['--end-group'] if grouped else [])]
            for reference in (True,False):
                image=self.image('bald',objects,['-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root],reference)
                self.assertEqual(self.tool([image]).returncode,0)
        definition=self.obj('newdef','.data\n.globl added\nadded: .quad 1\n')
        for weak in (False,True):
            use=self.obj('use',('.weak added\n' if weak else '')+'.data\n.quad added\n')
            for earlier in (False,True):
                objects=[main,*([definition] if earlier else []),'--as-needed','--start-group',self.root/'libS.so',common,use,*([] if earlier else [definition]),'--end-group']
                for reference in (True,False):
                    image=self.image('bald',objects,['-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root],reference)
                    self.assertEqual(self.tool([image]).returncode,11 if not weak and not earlier else 0)
        tentative=self.obj('newcommon','.comm added,8,8\n')
        use=self.obj('newuse','.data\n.quad added\n')
        for reference in (True,False):
            image=self.image('bald',[main,'--as-needed','--start-group',self.root/'libS.so',common,use,tentative,'--end-group'],['-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root],reference)
            self.assertEqual(self.tool([image]).returncode,11)
        mainref=self.obj('mainref','.data\n.quad bfn\n')
        for needs_added in (False,True):
            libref=self.obj('libref','.data\n.globl bfn\nbfn: .quad 1\n'+('.quad added\n' if needs_added else ''))
            self.checked(['ld','-shared',libref,'-soname','libRef.so','-o',self.root/'libRef.so'])
            for reference in (True,False):
                image=self.image('bald',[main,mainref,'--as-needed','--start-group',self.root/'libS.so',common,self.root/'libRef.so',definition,'--end-group'],['-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root],reference)
                self.assertEqual(self.tool([image]).returncode,11 if needs_added else 0, f"reference={reference} needs_added={needs_added}")

if __name__ == '__main__': unittest.main()
