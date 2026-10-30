#!/usr/bin/env python3
"""Real-object regressions for the frozen second seven open findings F1523--F1529."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols
Audit.binary = Path(sys.argv.pop(1)).resolve()
HOST_REFERENCES = '--host-references' in sys.argv
if HOST_REFERENCES: sys.argv.remove('--host-references')

class SecondSeven(Audit):
    def linked(self, objects, flags=(), flavor='bald'):
        result, out = self.link(flavor, objects, flags, reference=HOST_REFERENCES)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return out

    def test_f1524_gnu_aarch64_got_addends(self):
        for rtype, insn in [(313,0xf9400389),(310,0xf9400389),(301,0xf2800009),(302,0xd2a00009)]:
            texts=[]
            for addend in [0,8,-8]:
                obj=self.obj('got', '.text\n.globl _start\n_start: .inst 0x'+format(insn,'x')+'\n.reloc _start, R_AARCH64_LD64_GOTPAGE_LO15,gv+'+str(addend)+'\nret\n.data\n.globl gv\ngv: .quad 11\n',target='aarch64-linux-gnu')
                raw=bytearray(obj.read_bytes())
                for row,_ in elf(obj)['sections'].values():
                    if row[1]==4:
                        for at in range(row[4],row[4]+row[5],24):
                            info=struct.unpack_from('<Q',raw,at+8)[0]
                            struct.pack_into('<Q',raw,at+8,(info & ~0xffffffff)|rtype)
                obj.write_bytes(raw)
                out=self.linked([obj])
                texts.append(elf(out)['sections']['.text'][1])
            self.assertEqual(texts[0],texts[1],rtype)
            self.assertEqual(texts[0],texts[2],rtype)

    def test_f1528_i386_undefined_weak_dtpoff(self):
        obj = self.obj('weak', '.text\n.globl f\nf: leal wt@dtpoff(%eax),%eax\nret\n.section .debug_info,"",@progbits\n.long wt@dtpoff\n.weak wt\n.type wt,@tls_object\n', target='i386-linux-gnu')
        for mode in ['bald', 'ld.lld']:
            out = self.linked([obj], ['-m','elf_i386','-shared'], mode)
            self.assertEqual(elf(out)['sections']['.debug_info'][1], struct.pack('<I',0))
            self.assertIn(b'\x8d\x80\x00\x00\x00\x00', elf(out)['sections']['.text'][1])

    def test_f1526_unique_script_claim(self):
        obj = self.obj('unique', '.text\n.globl _start\n_start: ret\n.section .text.hot,"ax"\n.balign 4\nnop\nnop\n')
        for output in ['.text','.foo']:
            for body in ['*(.text*)','*(.text) *(.text.hot)','*(.text .text.hot)']:
                script = self.root/'unique.ld'
                script.write_text('SECTIONS { '+output+' : { '+body+' } }')
                out = self.linked([obj], ['-T',script,'--unique=.text.*'])
                p=elf(out)
                self.assertEqual(p['sections'][output][0][5],1)
                self.assertEqual(p['sections']['.text.hot'][0][5],2)

    def test_f1527_default_statement_mixed_types(self):
        for name, flags in [('.data','aw'),('.tdata','awT'),('.rodata','a')]:
            obj=self.obj('mixed',f'.section {name}.a,"{flags}",@nobits\n.globl z\nz: .zero 16\n.section {name}.b,"{flags}",@progbits\n.globl d\nd: .quad 42\n.text\n.globl _start\n_start: ret\n')
            out=self.linked([obj])
            p=elf(out); syms=elf_symbols(p)
            self.assertEqual(p['sections'][name][0][1],1)
            self.assertEqual(syms['d'][0]-syms['z'][0],16)
            self.assertEqual(p['sections'][name][0][5],24)

    def test_f1527_note_and_hashed_lookup(self):
        padding=''.join(f'.section .custom{i},"a",@progbits\n.byte 0\n' for i in range(40))
        obj=self.obj('notes',padding+'.section .rodata.a,"a",@note\n.globl n\nn: .zero 20\n.section .rodata.b,"a",@progbits\n.globl p\np: .long 42\n.text\n.globl _start\n_start: ret\n')
        out=self.linked([obj]);p=elf(out);syms=elf_symbols(p)
        self.assertEqual(p['sections']['.rodata'][0][1],7)
        self.assertGreater(p['sections']['.rodata'][0][3],p['sections']['.text'][0][3])
        self.assertIn('p',syms)
        self.assertIn('n',syms)
        self.assertEqual(syms['p'][0]-syms['n'][0],20)

    def test_f1527_parallel_mixed_types_and_notes(self):
        padding=''.join(f'.section .pad{i},"",@progbits\n' for i in range(8192))
        custom=''.join(f'.section .custom{i},"a",@progbits\n.byte 0\n' for i in range(40))
        obj=self.obj('parallel',padding+custom+'.section .data.a,"aw",@nobits\n.globl z\nz: .zero 16\n.section .data.b,"aw",@progbits\n.globl d\nd: .quad 42\n.section .rodata.a,"a",@note\n.globl n\nn: .zero 20\n.section .rodata.b,"a",@progbits\n.globl p\np: .long 42\n.text\n.globl _start\n_start: ret\n')
        out=self.linked([obj]);parsed=elf(out)
        self.assertEqual(parsed['sections']['.data'][0][1],1)
        syms=elf_symbols(parsed)
        for name in ['d','z','p','n']: self.assertIn(name,syms)
        self.assertEqual(syms['d'][0]-syms['z'][0],16)
        self.assertEqual(syms['p'][0]-syms['n'][0],20)
        self.assertEqual(parsed['sections']['.rodata'][0][1],7)
        self.assertGreater(parsed['sections']['.rodata'][0][3],parsed['sections']['.text'][0][3])

    def test_f1525_riscv_imported_difference(self):
        lib=self.obj('lib', '.text\n.globl libfn\n.type libfn,@function\nlibfn: ret\n.data\n.globl libvar\n.type libvar,@object\n.size libvar,8\nlibvar: .quad 77\n',target='riscv64-linux-gnu')
        so=self.linked([lib],['-shared']); saved=self.root/'lib.so'; saved.write_bytes(so.read_bytes())
        obj=self.obj('diff','.text\n.globl _start\n_start: ret\n.data\n.p2align 3\n.quad libfn - .\n.quad libvar - .\n',target='riscv64-linux-gnu')
        for mode in ['bald','ld.lld']:
            out=self.linked([obj,saved],[],mode)
            rel=self.checked(['readelf','-Wr',out]).decode()
            self.assertIn('R_RISCV_JUMP_SLOT',rel); self.assertIn('R_RISCV_COPY',rel)
            parsed=elf(out); row,data=parsed['sections']['.data']
            fn,var=struct.unpack_from('<qq',data)
            fn+=row[3];var+=row[3]+8
            plt=parsed['sections']['.plt'][0]
            self.assertTrue(plt[3] <= fn < plt[3]+plt[5])
            self.assertEqual(var,elf_symbols(parsed)['libvar'][0])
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
            obj,so,common=self.weak_common('.text\n.globl _start\n_start: '+ref+'; mov %edi,%ebx; call lib_get; add %ebx,%eax; mov %eax,%edi; mov $60,%eax; syscall\n.data\nptr: .quad counter\n')
            for mode in ['bald','ld.lld']:
                out=self.linked([obj,so,common],['--dynamic-linker','/lib64/ld-linux-x86-64.so.2'],mode)
                self.assertEqual(self.tool([out]).returncode,0)
                self.assertNotIn('R_X86_64_COPY',self.checked(['readelf','-Wr',out]).decode())
                self.assertNotEqual(elf_symbols(elf(out))['counter'][1],0)

    def test_f1523_collected_direct_reference_does_not_force_import(self):
        obj,so,common=self.weak_common('.text\n.globl _start\n_start: mov counter@GOTPCREL(%rip),%rax; mov (%rax),%ebx; call lib_get; add %ebx,%eax; mov %eax,%edi; mov $60,%eax; syscall\n.section .text.dead,"ax",@progbits\nmov counter(%rip),%eax;ret\n')
        out=self.linked([obj,so,common],['--gc-sections','--dynamic-linker','/lib64/ld-linux-x86-64.so.2'])
        self.assertEqual(self.tool([out]).returncode,0)
        self.assertNotEqual(elf_symbols(elf(out))['counter'][1],0)
        self.assertNotIn('R_X86_64_COPY',self.checked(['readelf','-Wr',out]).decode())

    def test_f1523_direct_reference_retains_copy(self):
        obj,so,common=self.weak_common('.text\n.globl _start\n_start: mov counter(%rip),%edi; mov $60,%eax; syscall\n')
        for extra in [[],['--gc-sections']]:
            out=self.linked([obj,so,common],[*extra,'--dynamic-linker','/lib64/ld-linux-x86-64.so.2'])
            self.assertEqual(self.tool([out]).returncode,5)
            self.assertIn('R_X86_64_COPY',self.checked(['readelf','-Wr',out]).decode())

    def test_f1529_needed_dso_precedes_later_common_archive(self):
        lib=self.cobj('needed','extern int s1; void *keep=&s1; int use3(void){return 3;}',['-fPIC'])
        so=self.linked([lib],['-shared']); saved=self.root/'needed.so';saved.write_bytes(so.read_bytes())
        strong=self.cobj('strong','int s1=41;')
        later=self.cobj('later','int s0=5; int s1;',['-fcommon'])
        for name,obj in [('early.a',strong),('later.a',later)]:self.checked(['ar','rcs',name,obj])
        main=self.obj('entry','.text\n.globl _start\n_start: call use3; mov s1(%rip),%edi; add s0(%rip),%edi; mov $60,%eax; syscall\n.weak s1\n')
        unused=self.cobj('unused','int unused;')
        self.checked(['ar','rcs','unused.a',unused])
        proxy=self.obj('proxy','.text\n.globl proxy\n.type proxy,@function\nproxy: jmp use3\n')
        self.checked(['ar','rcs','proxy.a',proxy])
        proxy_main=self.obj('proxy-entry','.text\n.globl _start\n_start: call proxy; mov s1(%rip),%edi; add s0(%rip),%edi; mov $60,%eax; syscall\n.weak s1\n')
        for entry,prefix in [(main,[]),(main,[self.root/'unused.a']),(proxy_main,[self.root/'proxy.a'])]:
            out=self.linked([entry,*prefix,'--as-needed',saved,'--no-as-needed',self.root/'early.a',self.root/'later.a'],['--dynamic-linker','/lib64/ld-linux-x86-64.so.2'])
            self.assertEqual(self.tool([out]).returncode,46)
        out=self.linked([main,later,'--as-needed',saved,'--no-as-needed',self.root/'early.a',self.root/'later.a'],['--dynamic-linker','/lib64/ld-linux-x86-64.so.2'])
        self.assertEqual(self.tool([out]).returncode,46)

    def test_f1529_unused_library_does_not_extract(self):
        lib=self.cobj('unused','extern int s1; void *keep=&s1;',['-fPIC'])
        so=self.linked([lib],['-shared']); saved=self.root/'unused.so';saved.write_bytes(so.read_bytes())
        strong=self.cobj('strong','int s1=41;')
        later=self.cobj('later','int s0=5; int s1;',['-fcommon'])
        for name,obj in [('early.a',strong),('later.a',later)]:self.checked(['ar','rcs',name,obj])
        main=self.obj('entry','.text\n.globl _start\n_start: mov s1(%rip),%edi; add s0(%rip),%edi; mov $60,%eax; syscall\n.weak s1\n')
        out=self.linked([main,'--as-needed',saved,'--no-as-needed',self.root/'early.a',self.root/'later.a'],['--dynamic-linker','/lib64/ld-linux-x86-64.so.2'])
        self.assertEqual(self.tool([out]).returncode,5)
        self.assertNotIn('NEEDED',self.checked(['readelf','-d',out]).decode())

    def test_retained_unique_and_mixed_type_edits(self):
        script=self.root/'edit.ld';script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(.data*) } }')
        for size in [2,9,3]:
            obj=self.obj('edit','.text\n.globl _start\n_start: ret\n.section .text.hot,"ax"\n.zero '+str(size)+'\n.data\n.quad 42\n')
            flags=['-T',script,'--unique=.text.*']
            out,_=self.compare('bald',[obj],flags)
            self.assertGreaterEqual(elf(out)['sections']['.text.hot'][0][5],size)
            self.assertEqual(elf(out)['sections']['.text.hot'][1][:size],bytes(size))
            self.compare('bald',[obj],flags)

if __name__=='__main__':
    if HOST_REFERENCES:
        names=[n for n in unittest.defaultTestLoader.getTestCaseNames(SecondSeven)
               if not any(part in n for part in ['f1524','f1525','retained'])]
        result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(SecondSeven(n) for n in names))
        sys.exit(not result.wasSuccessful())
    unittest.main()
