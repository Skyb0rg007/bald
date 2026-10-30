#!/usr/bin/env python3
"""Real-object regressions for the frozen second seven open findings F1523--F1529."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols
Audit.binary = Path(sys.argv.pop(1)).resolve()

class SecondSeven(Audit):
    def linked(self, objects, flags=(), flavor='bald'):
        result, out = self.link(flavor, objects, flags)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return out

    def test_f1524_gnu_aarch64_got_addends(self):
        for form in ['ldr x9,[x28,#:gotpage_lo15:gv+8]', 'ldr x9,[x28,#:gotoff_lo15:gv+8]',
                     'movz x9,#:gotoff_g1:gv+8; movk x9,#:gotoff_g0_nc:gv+8; ldr x9,[x28,x9]']:
            with self.subTest(form=form):
                obj = self.obj('got', '.text\n.globl _start\n_start: adrp x28,_GLOBAL_OFFSET_TABLE_\n'+form+'\nldr x0,[x9]\nmov x8,#93\nsvc #0\n.data\n.globl gv\ngv: .quad 11\n', target='aarch64-linux-gnu')
                out = self.linked([obj])
                # All forms select gv's slot, not the following (absent) slot.
                p = elf(out)
                text = p['sections']['.text'][1]
                insn = struct.unpack_from('<I', text, 4)[0]
                if form.startswith('ldr'):
                    self.assertEqual((insn >> 10 & 4095)*8, 8)
                else:
                    self.assertEqual(struct.unpack_from('<I', text, 8)[0] >> 5 & 65535, 8)

    def test_f1528_i386_undefined_weak_dtpoff(self):
        obj = self.obj('weak', '.text\n.globl f\nf: leal wt@dtpoff(%eax),%eax\nret\n.section .debug_info,"",@progbits\n.long wt@dtpoff+7\n.weak wt\n.type wt,@tls_object\n', target='i386-linux-gnu')
        for mode in ['bald', 'ld.lld']:
            out = self.linked([obj], ['-m','elf_i386','-shared'], mode)
            self.assertEqual(elf(out)['sections']['.debug_info'][1], struct.pack('<I',7))
            self.assertIn(b'\x8d\x80\x00\x00\x00\x00', elf(out)['sections']['.text'][1])

    def test_f1526_unique_script_claim(self):
        obj = self.obj('unique', '.text\n.globl _start\n_start: ret\n.section .text.hot,"ax"\n.balign 4\nnop\nnop\n')
        for body in ['*(.text*)','*(.text) *(.text.hot)','*(.text .text.hot)']:
            script = self.root/'unique.ld'
            script.write_text('SECTIONS { .text : { '+body+' } }')
            out = self.linked([obj], ['-T',script,'--unique=.text.*'])
            p=elf(out)
            self.assertEqual(p['sections']['.text'][0][5],1)
            self.assertEqual(p['sections']['.text.hot'][0][5],2)

    def test_f1527_default_statement_mixed_types(self):
        for name, flags in [('.data','aw'),('.tdata','awT')]:
            obj=self.obj('mixed',f'.section {name}.a,"{flags}",@nobits\n.globl z\nz: .zero 16\n.section {name}.b,"{flags}",@progbits\n.globl d\nd: .quad 42\n.text\n.globl _start\n_start: ret\n')
            out=self.linked([obj])
            p=elf(out); syms=elf_symbols(p)
            self.assertEqual(p['sections'][name][0][1],1)
            self.assertEqual(syms['d'][0]-syms['z'][0],16)
            self.assertEqual(p['sections'][name][0][5],24)

    def test_f1525_riscv_imported_difference(self):
        lib=self.obj('lib', '.text\n.globl libfn\n.type libfn,@function\nlibfn: ret\n.data\n.globl libvar\n.type libvar,@object\n.size libvar,8\nlibvar: .quad 77\n',target='riscv64-linux-gnu')
        so=self.linked([lib],['-shared']); saved=self.root/'lib.so'; saved.write_bytes(so.read_bytes())
        obj=self.obj('diff','.text\n.globl _start\n_start: ret\n.data\n.p2align 3\n.quad libfn - .\n.quad libvar - .\n',target='riscv64-linux-gnu')
        for mode in ['bald','ld.lld']:
            out=self.linked([obj,saved],[],mode)
            rel=self.checked(['readelf','-Wr',out]).decode()
            self.assertIn('R_RISCV_JUMP_SLOT',rel); self.assertIn('R_RISCV_COPY',rel)
            result,_=self.link(mode,[obj,saved],['-pie'])
            self.assertNotEqual(result.returncode,0)

    def cobj(self,name,source,flags=()):
        path=self.root/(name+'.c'); path.write_text(source)
        out=path.with_suffix('.o')
        self.checked(['gcc','-c',*flags,path,'-o',out]); return out

    def weak_common(self,code):
        lib=self.cobj('libw','__attribute__((weak)) int counter=5; int lib_get(void){return counter;}', ['-fPIC'])
        so=self.linked([lib],['-shared']); saved=self.root/'libw.so'; saved.write_bytes(so.read_bytes())
        common=self.cobj('common','int counter;',['-fcommon'])
        obj=self.obj('main',code)
        return obj,saved,common

    def test_f1523_common_with_got_and_absolute_references(self):
        for ref in ['mov counter@GOTPCREL(%rip),%rax; mov (%rax),%edi',
                    'mov ptr(%rip),%rax; mov (%rax),%edi']:
            obj,so,common=self.weak_common('.text\n.globl _start\n_start: '+ref+'; mov $60,%eax; syscall\n.data\nptr: .quad counter\n')
            for mode in ['bald','ld.lld']:
                out=self.linked([obj,so,common],['--dynamic-linker','/lib64/ld-linux-x86-64.so.2'],mode)
                self.assertEqual(self.tool([out]).returncode,0)
                self.assertNotIn('GLOB_DAT',self.checked(['readelf','-Wr',out]).decode())
                self.assertNotEqual(elf_symbols(elf(out))['counter'][1],0)

    def test_f1523_direct_reference_retains_copy(self):
        obj,so,common=self.weak_common('.text\n.globl _start\n_start: mov counter(%rip),%edi; mov $60,%eax; syscall\n')
        out=self.linked([obj,so,common],['--dynamic-linker','/lib64/ld-linux-x86-64.so.2'])
        self.assertEqual(self.tool([out]).returncode,5)
        self.assertIn('R_X86_64_COPY',self.checked(['readelf','-Wr',out]).decode())

    def test_f1529_needed_dso_precedes_later_common_archive(self):
        lib=self.cobj('needed','extern int s1; void *keep=&s1; int use3(void){return 3;}',['-fPIC'])
        so=self.linked([lib],['-shared']); saved=self.root/'needed.so';saved.write_bytes(so.read_bytes())
        strong=self.cobj('strong','int s1=41;')
        later=self.cobj('later','int s0=5; int s1;',['-fcommon'])
        for name,obj in [('early.a',strong),('later.a',later)]:self.checked(['ar','rcs',name,obj])
        main=self.obj('entry','.text\n.globl _start\n_start: call use3; mov s1(%rip),%edi; add s0(%rip),%edi; mov $60,%eax; syscall\n.weak s1\n')
        out=self.linked([main,'--as-needed',saved,'--no-as-needed',self.root/'early.a',self.root/'later.a'],['--dynamic-linker','/lib64/ld-linux-x86-64.so.2'])
        self.assertEqual(self.tool([out]).returncode,46)

if __name__=='__main__': unittest.main()
