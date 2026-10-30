#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Retained regression coverage for the requested round-eight repairs."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Repairs(Audit):
    def script(self, text):
        p = self.root / 'layout.ld'
        p.write_text(text)
        return p

    def image(self, flavor, obj, script, reference=False, flags=()):
        result, path = self.link(flavor, [obj], ['-T', script, *flags], reference=reference,
                                 output='ref' if reference else 'out')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return Elf(path)

    def lma(self, image, name):
        h = image.sections[name]
        for kind, _, off, vma, lma, filesz, _, _ in image.segments:
            if kind == 1 and off <= h[4] and h[4] + h[5] <= off + filesz:
                return lma + h[3] - vma
        self.fail('missing LOAD: ' + name)

    def test_f1471_elf_boundary_symbol_survives_replacements(self):
        import os
        import subprocess
        (self.root/'ld').symlink_to(self.binary)
        sources = {
            'm': '#include <stdio.h>\nint fa(int);int same(void);int main(){printf("%d %d\\n",fa(3),same());}',
            'b': '__asm__(".text\\n.globl marker\\nmarker:");',
            'c': 'extern char marker[];char *volatile mref=marker;',
        }
        cc = ['gcc','-O1','-fPIE','-ffunction-sections','-falign-functions=1']
        for name, source in sources.items():
            path = self.root / (name + '.c'); path.write_text(source)
            self.checked([*cc,'-c',path,'-o',name+'.o'])
        for version in range(3):
            source = 'int fa(int x){volatile int k=x;for(int i=0;i<x;i++)k+=i;'
            if version: source += '__asm__ volatile(".rept 128\\n nop\\n.endr");'
            source += 'return k;}'
            source += 'extern char marker[];extern char *volatile mref;int same(void){return marker==mref;}' if version == 2 else 'int same(void){__asm__ volatile(".rept 32\\n nop\\n.endr");return 0;}'
            path = self.root / 'a.c'; path.write_text(source)
            self.checked([*cc,'-c',path,'-o','a.o'])
            cmd = ['gcc','-B'+str(self.root),'-pie','-Wl,--incremental,--stats,--no-fork','m.o','b.o','a.o','c.o','-o','out']
            result = subprocess.run(cmd,cwd=self.root,capture_output=True,env=dict(os.environ,BALD_CACHE=str(self.root/'cache')),timeout=90)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            if version: self.assertIn(b'replace-link:', result.stderr)
            symbols = Elf(self.root/'out').symbols()
            self.assertIn('marker', symbols)
            if version == 0: self.assertEqual(symbols['marker'][0], symbols['fa'][0])
            if version == 2:
                self.assertEqual(self.checked([self.root/'out']).split()[-1], b'1')

    def test_f1471_pe_boundary_symbol_survives_patch(self):
        main = self.obj('main', '.section .rdata$set_a_a,"dr"\n.p2align 2\n.globl __start_set_a\n__start_set_a:\n.text\n.globl entry\nentry: movl arr(%rip),%eax; ret\n', target='x86_64-windows-msvc')
        for value in [1, 5, 9]:
            obj = self.obj('edit', '.section .rdata$set_a_m,"dr"\n.p2align 2\n.long 77\n.data\n.globl arr\narr: .long ' + str(value) + '\n', target='x86_64-windows-msvc')
            result, path = self.link('lld-link', [main, obj], ['/entry:entry','/subsystem:console','/nodefaultlib','/debug:symtab'], warm=True)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            if value != 1: self.assertIn(b'patch-link:', result.stderr)
            self.assertIn(b'__start_set_a', self.checked(['llvm-nm', path]))

    def test_f1472_pe_wrapped_ir_blocks_ipo(self):
        from script_support import load_script
        pe = load_script('pe-emulate.py')
        for mode in ['full', 'thin']:
            objects = []
            for name, source in [('call', 'int foo(int); int entry(void){return foo(1);}'),
                                 ('real', 'int foo(int x){return x+1;}'),
                                 ('wrap', 'int __real_foo(int); int __wrap_foo(int x){return __real_foo(x)*10;}')]:
                path = self.root / (name + '.c'); path.write_text(source)
                obj = path.with_suffix('.obj')
                self.checked(['clang', '--target=x86_64-windows-msvc', '-O2', '-flto=' + mode, '-c', path, '-o', obj])
                objects.append(obj)
            result, path = self.link('lld-link', objects, ['/entry:entry', '/subsystem:console', '/nodefaultlib', '-wrap:foo'])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            result = pe.run(path)
            self.assertIsNone(result.fault, result)
            self.assertEqual(result.exit_code, 20, result)

    def test_f1475_empty_relro_range(self):
        obj = self.obj('empty', '.globl _start\n_start: ret\n.data\n.quad 5\n')
        for end in ['0', '24']:
            script = self.script('SECTIONS { . = 0x4000b0; .text : { *(.text) } . = DATA_SEGMENT_ALIGN(0x1000,0x1000); .fini_array : { *(.fini_array) } . = DATA_SEGMENT_RELRO_END(' + end + ', .); .data : { *(.data) } .bss : { *(.bss) } . = DATA_SEGMENT_END(.); }')
            actual = self.image('bald', obj, script)
            reference = self.image('bald', obj, script, True)
            self.assertEqual(actual.sections['.data'][3], reference.sections['.data'][3])
            self.assertFalse(any(p[0] == 0x6474e552 for p in actual.segments))

    def test_f1477_archive_comdat_parse_order(self):
        header = self.root / 'h.h'
        header.write_text('struct S { int v; [[noreturn]] __attribute__((noinline)) void boom() const { __builtin_trap(); } __attribute__((noinline)) int get(int i) const { if(i>100) boom(); return v+i; } };')
        sources = {
            'm1': '#include "h.h"\nint y_fn(int); int x1(int i){S s{3};return s.get(i)+y_fn(i);}',
            'm2': '#include "h.h"\nint x2(int i){S s{4};return s.get(i);}',
            'm3': 'int y_fn(int i){return i*10;}',
            'b': '#include "h.h"\nint x1(int);int x2(int);extern "C" int t_x(){S s{5};return s.get(1)+x1(2)+x2(3);}',
        }
        for bitcode in [False, True]:
            for name, source in sources.items():
                path = self.root / (name + '.cpp'); path.write_text(source)
                self.checked(['clang++', '--target=wasm32', '-O1', *(['-flto'] if name == 'b' and bitcode else []), '-c', path, '-o', name + '.o'])
            for members, inputs in [(['m3.o','m1.o','m2.o'], ['b.o','lib.a']), (['m1.o','m3.o'], ['b.o','lib.a','m2.o'])]:
                archive = self.root / 'lib.a'
                archive.unlink(missing_ok=True)
                self.checked(['llvm-ar', 'rcs', archive, *members])
                result, path = self.link('wasm-ld', inputs, ['--no-entry', '--export=t_x'])
                self.assertEqual(result.returncode, 0, (bitcode, members, result.stderr.decode()))
                output = self.checked(['node', '-e', 'WebAssembly.instantiate(require("fs").readFileSync(process.argv[1])).then(x=>console.log(x.instance.exports.t_x()))', path])
                self.assertEqual(output.strip(), b'38')

    def test_f1473_pe_input_aliases_and_target(self):
        for arch, target in [('x86_64','pei-x86-64'), ('i686','pei-i386')]:
            linker = self.root / (arch + '-w64-mingw32-ld')
            linker.symlink_to(self.binary)
            obj = self.obj('alias', '.text\n.globl entry\nentry: ret\n', target=arch+'-windows-gnu')
            (self.root/'blob').write_bytes(b'abc')
            for flags in [['-b','binary','blob','--format='+target,obj],
                          ['-T',self.script('TARGET('+target+') INPUT('+str(obj)+') SECTIONS { .unused : { *(.never) } } INSERT AFTER .text;')]]:
                self.checked([linker,'--no-fork','--entry=entry',*flags,'-o',self.root/'alias.exe'])

    def test_f1474_generated_section_with_body(self):
        obj = self.obj('rel', '.globl _start\n_start: ret\n.section .rodata,"a"\n.quad 1\n.data\n.quad _start\n')
        for body in ['*(.rela*) . = ALIGN(8);', '. = ALIGN(8); *(.rela*)', '*(.rela*) BYTE(0)', '*(.rela*) . += 8;']:
            script = self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } .rela.dyn : { ' + body + ' } .data : { *(.data) } }')
            for flavor in ['bald', 'ld.lld']:
                actual = self.image(flavor, obj, script, flags=['-pie', '--no-dynamic-linker'])
                reference = self.image(flavor, obj, script, True, ['-pie', '--no-dynamic-linker'])
                self.assertEqual(actual.sections['.rela.dyn'][1:3], reference.sections['.rela.dyn'][1:3])
                self.assertLess(actual.sections['.rodata'][3], actual.sections['.rela.dyn'][3])

    def test_f1476_empty_overlay_lead(self):
        obj = self.obj('overlay', '.globl _start\n_start: .byte 0xc3\n.section .ovb,"ax"\n.byte 0xbb\n.data\n.byte 0xdd\n')
        for lead in ['', 'x = .;']:
            for load in ['AT> rom', '']:
                at = '' if load else 'AT(0x900001)'
                script = self.script('MEMORY { rom (rx) : ORIGIN = 0x900000, LENGTH = 1M ram (rwx) : ORIGIN = 0x1000, LENGTH = 1M } SECTIONS { .text : { *(.text) } > ram AT> rom OVERLAY : ' + at + ' { .ov1 { ' + lead + ' *(.ova) } .ov2 { *(.ovb) } } > ram ' + load + ' .data : { *(.data) } > ram ' + ('AT> rom' if load else '') + ' }')
                actual = self.image('bald', obj, script)
                reference = self.image('bald', obj, script, True)
                for name in ['.ov2', '.data']:
                    self.assertEqual(self.lma(actual, name), self.lma(reference, name), (lead, load, name))

    def test_f1478_orphan_inherited_lma(self):
        obj = self.obj('lma', '.globl _start\n_start: ret\n.section .a,"aw"\n.p2align 4\n.byte 1,2,3,4,5\n.section .orph,"aw"\n.fill 0x20,1,7\n.section .b,"a"\n.p2align 2\n.short 9\n')
        script = self.script('SECTIONS { .text : { *(.text) } .o3 : AT(0x1001) { *(.a) } .o4 : { *(.b) } _l4 = LOADADDR(.o4); }')
        actual = self.image('bald', obj, script)
        reference = self.image('bald', obj, script, True)
        self.assertEqual(actual.symbols()['_l4'][0], reference.symbols()['_l4'][0])


if __name__ == '__main__':
    Repairs.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
