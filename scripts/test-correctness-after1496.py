#!/usr/bin/env python3
"""Real-object regressions for the post-F1496 correctness repairs."""
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()

class Repairs(Audit):
    def test_excluded_debug_is_stripped_from_partial_links(self):
        obj = self.obj('debug', '.text\n.globl f\nf: ret\n.section .debug_info.dwo,"e",@progbits\n.byte 42\n.section .gnu.debuglto_.debug_info,"e",@progbits\n.byte 43\n.section .excluded,"e",@progbits\n.byte 44\n')
        for strip in ([], ['-S'], ['-s']):
            reports = []
            for reference in (True, False):
                result, image = self.link('bald', [obj], ['-r', *strip], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                report = self.checked(['readelf', '-SW', image]).decode()
                names = set(re.findall(r'\.(?:debug_info.dwo|gnu.debuglto_.debug_info|excluded)\b', report))
                reports.append(names)
            self.assertEqual(*reports)
            self.assertIn('.excluded', reports[1])
            self.assertEqual('.debug_info.dwo' in reports[1], not strip)

    def test_ppc_dq_keeps_register_and_store_bits(self):
        for target, emulation in [('powerpc64le-linux-gnu', 'elf64lppc'), ('powerpc64-linux-gnu', 'elf64ppc')]:
            obj = self.obj('dq', '.abiversion 2\n.text\n.globl _start\n_start:\naddis 3,2,a@ha\nlxv 34,a@l(3)\nstxv 34,a@l(3)\nlq 4,a@l(3)\n.data\n.p2align 4\na: .quad 1,2\n.section .toc,"aw"\n.p2align 4\n.quad a\n', target, ['-mcpu=power9'])
            reports = []
            for reference in (True, False):
                result, image = self.link('ld.lld', [obj], ['-m', emulation], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                report = self.checked(['llvm-objdump', '-d', image]).decode()
                reports.append(re.findall(r'\b(lxv|stxv|lq)\s+(\d+),', report))
            self.assertEqual(*reports)
            self.assertTrue(('stxv', '34') in reports[1])

class Pe(Audit):
    def test_multiple_definition_files_follow_frontend_policy(self):
        obj = self.obj('exports', '.text\n.globl entry,f,g\nentry: ret\nf: ret\ng: ret\n', 'x86_64-w64-windows-gnu')
        a,b = self.root/'a.def',self.root/'b.def'
        a.write_text('LIBRARY first.dll\nEXPORTS\nf\n')
        b.write_text('LIBRARY second.dll\nEXPORTS\ng\n')
        for flavor in ('bald','ld.lld'):
            reports=[]
            for reference in (True,False):
                result,image=self.link(flavor,[obj,a,b],['-m','i386pep','--dll','-e','entry'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode())
                report=self.checked(['llvm-readobj','--coff-exports',image]).decode()
                reports.append(set(re.findall(r'Name: (\w+)',report)))
            self.assertEqual(*reports)
            self.assertEqual(reports[1],{'f','g'} if flavor=='bald' else {'g'})

class Wasm(Audit):
    def cobj(self, name, text, flags=()):
        source = self.root / (name + '.c')
        source.write_text(text)
        output = source.with_suffix('.o')
        self.checked(['clang', '--target=wasm32', '-O1', *flags, '-c', source, '-o', output])
        return output

    def execute(self, image, body):
        runner = self.root / 'run.js'
        runner.write_text("const fs=require('fs'); (async()=>{const {instance:i}=await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), {env:{renamed:x=>x+7}, 'GOT.mem':{value:new WebAssembly.Global({value:'i32',mutable:true},4096)}});" + body + "})().catch(e=>{console.error(e);process.exit(1)});")
        self.checked(['node', runner, image])

    def test_explicit_import_name_applies_to_plain_references(self):
        a = self.cobj('named', '__attribute__((import_name("renamed"))) int f(int); int named(int x){return f(x);}')
        b = self.cobj('plain', 'int f(int); int plain(int x){return f(x);}')
        for order in ([a,b], [b,a]):
            for policy in ([], ['--unresolved-symbols=ignore-all'], ['--warn-unresolved-symbols']):
                for reference in (True, False):
                    result, image = self.link('wasm-ld', order, ['--no-entry', '--export=named', '--export=plain', *policy], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.execute(image, 'if(i.exports.named(3)!==10 || i.exports.plain(3)!==10)throw Error("call result");')

    def test_ignored_function_has_one_address(self):
        a = self.cobj('a', 'void f(void); void *a(void){return f;}')
        b = self.cobj('b', 'void f(void); void *b(void){return f;}')
        for policy in ('--unresolved-symbols=ignore-all', '--warn-unresolved-symbols'):
            for reference in (True, False):
                result, image = self.link('wasm-ld', [a,b], ['--no-entry', '--export=a', '--export=b', policy], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.execute(image, 'if(i.exports.a()!==i.exports.b())throw Error("function addresses differ");')

    def test_nonshared_tls_pointer_gets_dynamic_fixup(self):
        a = self.cobj('tls', 'extern int value; _Thread_local int *volatile pointer=&value; int run(void){return *pointer;}', ['-matomics','-mbulk-memory'])
        for reference in (True, False):
            result, image = self.link('wasm-ld', [a], ['--no-entry', '--export=run', '--export-if-defined=__wasm_apply_data_relocs', '--unresolved-symbols=import-dynamic'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.execute(image, 'new DataView(i.exports.memory.buffer).setInt32(4096,23,true); i.exports.__wasm_apply_data_relocs(); if(i.exports.run()!==23)throw Error("TLS pointer");')

class Retained(Audit):
    def compile(self, name, text, opt='-O0'):
        source = self.root / (name + '.c')
        source.write_text(text)
        self.checked(['gcc', opt, '-c', source, '-o', source.with_suffix('.o')])

    def relink(self, cold=False):
        if not (self.root / 'ld').exists():
            (self.root / 'ld').symlink_to(self.binary)
        args = ['gcc', '-B' + str(self.root), self.root/'main.o', self.root/'edit.o',
                '-Wl,--incremental,--stats,--no-fork,--threads=1', '-o', self.root/('cold' if cold else 'out')]
        result = self.tool(args, cache=not cold)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stderr.decode()

    def test_include_search_dirs_have_source_order_and_cli_precedence(self):
        obj = self.obj('include-order', '.text\n.globl _start\n_start: ret\n')
        for name,value in [('first',17),('second',34),('cli',51)]:
            (self.root/name).mkdir()
            (self.root/name/'body.ld').write_text(f'BYTE({value})')
        script=self.root/'order.ld'
        for flavor in ('bald','ld.lld'):
            for reference in (True,False):
                script.write_text('SECTIONS { .text : { *(.text) INCLUDE body.ld } } SEARCH_DIR(first)')
                result,_=self.link(flavor,[obj],['-T',script],reference=reference)
                self.assertNotEqual(result.returncode,0)
                script.write_text('SEARCH_DIR(first) SEARCH_DIR(second) SECTIONS { .text : { *(.text) INCLUDE body.ld } }')
                for flags,value in [([],17),(['-Lcli'],51)]:
                    result,image=self.link(flavor,[obj],[*flags,'-T',script],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
                    from correctness_completion_support import elf
                    self.assertEqual(elf(image)['sections']['.text'][1],bytes([0xc3,value]))

    def test_renamed_and_removed_locals_do_not_survive(self):
        self.compile('main', 'int g(int); int main(void){return g(3)==13 ? 0 : 1;}')
        for step, name in enumerate(['old_helper', 'fresh_func', 'last_helper']):
            self.compile('edit', 'static int ' + name + '(int x){volatile int y=x; return y*y+3;} int g(int x){volatile int y=x;return ' + name + '(y)+1;}')
            stats = self.relink()
            if step:
                self.assertIn('replace-link:', stats)
            report = self.checked(['nm', self.root/'out']).decode()
            for dead in ['old_helper', 'fresh_func', 'last_helper']:
                self.assertEqual(dead in report, dead == name)
            self.assertEqual(self.tool([self.root/'out']).returncode, 0)

    def test_second_patch_removes_zero_filled_tls(self):
        self.check_tls_removal(keep_template=True)

    def test_removing_last_tls_segment_uses_cold_geometry(self):
        self.check_tls_removal(keep_template=False)

    def check_tls_removal(self, keep_template):
        main = ('__thread int retained_tls=1; int g(int); '
                'int main(void){return g(3)<0 || retained_tls!=1;}' if keep_template else
                'int g(int); int main(void){return g(3)<0;}')
        self.compile('main', main, '-O1')
        sources = [
            '__thread int tl_a=3; __thread int tl_z; int g(int x){volatile int y=x;tl_z+=y;return y+1+tl_a+tl_z;}',
            '__thread int tl_a=3; __thread int tl_z; int g(int x){volatile int y=x;tl_z+=y;y=y*y*7+5;return y+1+tl_a+tl_z;}',
            'int g(int x){volatile int y=x;y=y*y*3+1;return y+x;}',
        ]
        for step, source in enumerate(sources):
            self.compile('edit', source, '-O1')
            stats = self.relink()
            if step == 1 or (step == 2 and keep_template):
                self.assertIn('replace-link:', stats)
            elif step == 2:
                self.assertNotIn('replace-link:', stats)
                self.assertIn('the last thread-local data goes, and its segment with it', stats)
        self.relink(cold=True)
        for name in ('out','cold'):
            report = self.checked(['readelf', '-sW', self.root/name]).decode()
            self.assertNotIn('tl_z', report)
            self.assertNotIn('tl_a', report)
            headers = self.checked(['readelf', '-lW', self.root/name]).decode()
            self.assertEqual(bool(re.search(r'^\s*TLS\s', headers, re.M)), keep_template)
            self.assertEqual(self.tool([self.root/name]).returncode, 0)

    def test_search_dir_is_visible_to_later_includes(self):
        obj = self.obj('includes', '.text\n.globl _start\n_start: ret\n')
        (self.root/'inc').mkdir()
        (self.root/'inc/body.ld').write_text('BYTE(0x5a) SHORT(0x1234)')
        script = self.root/'includes.ld'
        script.write_text('SEARCH_DIR(inc) SECTIONS { . = 0x20000; .text : { *(.text) INCLUDE body.ld } }')
        for flavor in ('bald','ld.lld'):
            for implicit in (False, True):
                flags = [script] if implicit else ['-T',script]
                for reference in (True,False):
                    result, image = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
                    self.assertIn(b'\x5a\x34\x12', image.read_bytes())

class EmptySections(Audit):
    def test_empty_section_queries_and_counter(self):
        obj = self.obj('empty', '.text\n.globl _start\n_start: ret\n.data\n.long 7\n')
        scripts = [
            'SECTIONS { . = 0x20001; .text : { *(.text) } .e ALIGN(4096) : { } .data ALIGN(8) : { *(.data) } end = .; }',
            'SECTIONS { . = 0x20000; .text : { *(.text) } .e : ALIGN(64) { mark = .; } a = ALIGNOF(.e); .data : { *(.data) } end = .; }',
            'SECTIONS { . = 0x20000; .text : { *(.text) } .e : ALIGN(64) { } a = ALIGNOF(.e); }',
            'SECTIONS { . = 0x20000; .text : { *(.text) } .e : AT(0x1234) { } a = LOADADDR(.e); .data : { *(.data) } end = .; }',
            'SECTIONS { . = 0x20000; .text : { *(.text) } .e ALIGN(4096) : { mark = .; } .data : { *(.data) } end = .; }',
            'MEMORY { ROM (rx) : ORIGIN = 0x10000, LENGTH = 64K RAM (rw) : ORIGIN = 0x30000, LENGTH = 64K } SECTIONS { .text : { *(.text) } > ROM .e : { *(.absent) } > RAM AT> ROM a = ADDR(.e); .data : { *(.data) } > RAM end = .; }',
        ]
        for flavor in ('bald', 'ld.lld'):
            for text in scripts:
                with self.subTest(flavor=flavor, script=text):
                    script = self.root / 'empty.ld'
                    script.write_text(text)
                    reports = []
                    for reference in (True, False):
                        result, image = self.link(flavor, [obj], ['-T', script], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        report = self.checked(['nm', image]).decode()
                        reports.append({name: int(value,16) for value, name in re.findall(r'([0-9a-f]+) \w (a|end|mark)\b', report)})
                    self.assertEqual(*reports)

if __name__ == '__main__':
    unittest.main()
