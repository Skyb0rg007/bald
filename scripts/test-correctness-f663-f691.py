#!/usr/bin/env python3
"""Round-2 linker-script repairs: reference links, exact observations, retained/fresh parity."""
import os
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

REFERENCE_ONLY = os.environ.get('BALD_AUDIT_REFERENCE_ONLY') == '1'


class Scripts(Audit):
    def setUp(self):
        super().setUp()
        self.input = self.obj('a', '.globl _start,foo\n.text\n_start: ret\nfoo: ret\n.section .rodata,"a"\n.quad 2\n.data\n.quad 1\n')

    def script(self, text, mode='bald', success=True):
        path = self.root/'layout.ld'
        path.write_text(text)
        result, reference = self.link(mode, [self.input], ['-T', path], output='reference', reference=True)
        self.assertEqual(result.returncode == 0, success, (text, result.stderr.decode()))
        if REFERENCE_ONLY:
            return reference, reference
        ordinary, image = self.link(mode, [self.input], ['-T', path], output='semantic')
        self.assertEqual(ordinary.returncode == 0, success, ordinary.stderr.decode())
        self.compare(mode, [self.input], ['-T', path], success=success)
        return image, reference

    def symbols(self, image):
        rows = self.checked(['llvm-nm', '--defined-only', image]).decode().splitlines()
        return {row.split()[-1]: int(row.split()[0], 16) for row in rows if len(row.split()) >= 3}

    def value(self, text, names=('x',), mode='bald'):
        image, reference = self.script(text, mode)
        actual, expected = self.symbols(image), self.symbols(reference)
        self.assertEqual({n: actual[n] for n in names}, {n: expected[n] for n in names}, text)

    def test_F664_expression_names(self):
        for mode in ['bald', 'ld.lld']:
            for name in ['foo/2', 'foo~bar']:
                script = f'SECTIONS {{ .text : {{ *(.text) }} "{name}" = 7; x = {name}; }}'
                if mode == 'bald':
                    self.value(script, mode=mode)
                elif name == 'foo/2':
                    self.value(script, mode=mode)
            self.script('SECTIONS { .text : { *(.text) } x = ./**/; }', mode, success=mode=='ld.lld')
        for value in ['foo/ 4', 'foo/**/+1']:
            self.script(f'SECTIONS {{ .text : {{ *(.text) }} x = {value}; }}', success=False)

    def test_F665_attached_pattern_comments(self):
        for mode in ['bald', 'ld.lld']:
            for pattern in ['*(.rodata#comment\n)', 'KEEP(*(.rodata#comment\n))', '*(SORT(.rodata#comment\n))']:
                image, reference = self.script(f'SECTIONS {{ .text : {{ *(.text) }} .o : {{ {pattern} }} }}', mode)
                self.assertEqual(elf(image)['sections']['.o'][1], elf(reference)['sections']['.o'][1])

    def test_F666_quoted_location_counter(self):
        for mode in ['bald', 'ld.lld']:
            self.value('SECTIONS { . = 0x10000; .text : { *(.text) } x = "."; .data : { *(.data) y = "."; } }', ('x','y'), mode)

    def test_F667_function_keywords(self):
        for mode in ['bald', 'ld.lld']:
            for word in ['ALIGN','ORIGIN','LENGTH','ADDR','SIZEOF','ABSOLUTE','DEFINED','DATA_SEGMENT_END']:
                self.script(f'SECTIONS {{ .text : {{ *(.text) }} }} "{word}" = 7; x = {word} + 1;', mode, False)
            for kind in ['PROVIDE','HIDDEN','PROVIDE_HIDDEN']:
                self.script(f'SECTIONS {{ .text : {{ *(.text) }} {kind}(x += 1); }}', mode, False)
            self.script('SECTIONS { .text : { *(.text) } .e : { *() } }', mode, mode=='ld.lld')
            for fields in ['ORIGIN=0x1000, LENGTH = 0x1000', 'ORIGIN = 0x1000, LENGTH=0x1000', 'ORIGIN =0x1000, LENGTH = 0x1000']:
                self.script('MEMORY { r : '+fields+' } SECTIONS { .text : { *(.text) } >r }', mode, mode=='bald' and fields.startswith('ORIGIN =0'))
            for query in ['ADDR','LOADADDR','ALIGNOF']:
                self.script(f'SECTIONS {{ .text : {{ *(.text) }} x = {query}(NEXT_SECTION); .data : {{ *(.data) }} }}', mode, mode=='bald' and query=='ALIGNOF')
            for attr in ['ALIGN(8)','AT(0x1000)','SUBALIGN(8)','ONLY_IF_RO']:
                self.script(f'SECTIONS {{ .text :{attr} {{ *(.text) }} }}', mode, mode=='bald')
        for expr in ['DEFINED(NEXT)', 'NOLOAD', 'COPY', 'INFO', 'TYPE']:
            self.script(f'SECTIONS {{ .text : {{ *(.text) }} }} x = {expr};', success=False)
        for statement in ['PROVIDE(x= 1);', 'HIDDEN(x/**/ = 1);', '.e : { PROVIDE(x =1); }']:
            self.script('SECTIONS { .text : { *(.text) } '+statement+' }', success=False)

    def test_F668_ignored_expression_bytes(self):
        for expr in ['3 + @1', '3 + `1', '3 @ + 1', '3 + [ 1']:
            self.value('SECTIONS { .text : { *(.text) } x = '+expr+'; }')
        self.value('SECTIONS { .text : { *(.text) } x = 16; x %= 3; }')
        image, reference = self.version('v-1 { global: foo; };')
        for image in [image, reference]:
            strings = elf(image)['sections']['.dynstr'][1]
            self.assertIn(b'v\0', strings)
            self.assertNotIn(b'v-1\0', strings)

    def test_F669_wildcard_classes(self):
        for patterns in ['.ro=x .rodata', '=x .rodata', '.data == .foo']:
            self.script(f'SECTIONS {{ .text : {{ *(.text) }} .o : {{ *({patterns}) }} }}')
        for patterns in ['.ro&x .rodata','&x .rodata']:
            self.script(f'SECTIONS {{ .text : {{ *(.text) }} .o : {{ *({patterns}) }} }}', success=False)

    def test_F676_attached_commas(self):
        for patterns in ['.rodata,.data', '.rodata, .data', '.rodata ,.data', '.rodata , .data']:
            image, reference = self.script(f'SECTIONS {{ .text : {{ *(.text) }} .o : {{ *({patterns}) }} }}')
            actual, expected = elf(image)['sections'], elf(reference)['sections']
            self.assertEqual(actual.get('.o', (None,b''))[1], expected.get('.o', (None,b''))[1])

    def section_addresses(self, image):
        text = self.checked(['objdump', '-h', image]).decode()
        return {m[1]: tuple(int(m[n], 16) for n in [2,3,4]) for m in re.finditer(r'^\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', text, re.M)}

    def same_sections(self, text, names, mode='bald'):
        image, reference = self.script(text,mode)
        actual, expected = self.section_addresses(image), self.section_addresses(reference)
        self.assertEqual({n: actual[n] for n in names}, {n: expected[n] for n in names})

    def test_F670_implicit_region_breaks_load_inheritance(self):
        self.same_sections('MEMORY { rom (rx) : ORIGIN = 0x8000, LENGTH = 0x10000 ram (rwx) : ORIGIN = 0x20000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text) } .x 0x30000 : { *(.rodata) } AT>rom .data : { *(.data) } }', ['.text','.x','.data'])

    def test_F672_lld_explicit_address_below_region(self):
        text='MEMORY { rom (rx) : ORIGIN = 0x8000, LENGTH = 0x10000 ram (rwx) : ORIGIN = 0x20000, LENGTH = 0x10000 } SECTIONS { .text 0x1000 : { *(.text) } .data : { *(.data) } }'
        self.same_sections(text,['.text','.rodata','.data'],'ld.lld')
        self.script(text.replace('.text 0x1000 : { *(.text) }', '.text 0x1000 : { *(.text) } >rom'),success=False)

    def test_F678_absent_header_expressions(self):
        for mode in ['bald','ld.lld']:
            for clause in ['.e nosym : { *(.nothing) }', '.e : ALIGN(nosym) { *(.nothing) }', '.e : SUBALIGN(nosym) { *(.nothing) }']:
                self.script('SECTIONS { .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } '+clause+' }',mode,success=mode=='bald' and clause.startswith('.e :'))
            for expression in ['nosym','1/0']:
                self.script('SECTIONS { .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } .e : AT('+expression+') { *(.nothing) } }',mode,success=(expression=='nosym')==(mode=='bald'))

    def test_F682_tbss_alignment_advances_region(self):
        self.input=self.obj('tls','.globl _start\n.text\n_start: ret\n.section .tdata,"awT"\n.byte 1,2,3\n.section .tbss,"awT",@nobits\n.balign 32\n.zero 20\n.data\n.balign 4\n.long 7\n')
        text='MEMORY { RAM : ORIGIN = 0x20000000, LENGTH = 1M } SECTIONS { .text : { *(.text) } >RAM .tdata : { *(.tdata) } >RAM .tbss : { *(.tbss) } >RAM .data : { *(.data) } >RAM }'
        self.same_sections(text,['.tdata','.tbss','.data'])

    def test_F685_empty_input_preserves_lma(self):
        self.input=self.obj('empty','.globl _start\n.text\n_start: ret\n.section .d2,"aw"\n.quad 1\n.data\n')
        for at in ['AT (_etext)', '']:
            load = '' if at else 'AT> FLASH'
            text='MEMORY { FLASH (rx) : ORIGIN = 0x400000, LENGTH = 1M RAM (rwx) : ORIGIN = 0x600000, LENGTH = 1M } SECTIONS { .text : { *(.text) _etext = .; } >FLASH .data : '+at+' { *(.data) } > RAM '+load+' .data2 : { *(.d2) } > RAM }'
            self.same_sections(text,['.text','.data2'])

    def test_F691_nonallocated_sections_do_not_consume_region(self):
        self.input=self.obj('heap','.globl _start\n.text\n_start: ret\n.data\n.quad 1\n.bss\n.zero 0x100\n')
        for kind in ['COPY','INFO','DSECT','OVERLAY']:
            text='MEMORY { FLASH (rx) : ORIGIN = 0, LENGTH = 64K RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 0x4000 } SECTIONS { .text : { *(.text) } > FLASH .data : { *(.data) } > RAM AT> FLASH .heap ('+kind+') : { __HeapBase = .; . = . + 0x400; __HeapLimit = .; } > RAM .bss : { *(.bss) } > RAM .stack_dummy ('+kind+') : { . = . + 0x800; } > RAM .after : { LONG(1) } > RAM }'
            self.same_sections(text,['.heap','.bss','.stack_dummy','.after'])

    def version(self, text, mode='bald', dynamic=False, success=True):
        path = self.root/'version.map'; path.write_text(text)
        flags = ['-shared', '--dynamic-list' if dynamic else '--version-script', path]
        result, reference = self.link(mode, [self.input], flags, output='reference', reference=True)
        self.assertEqual(result.returncode == 0, success, (text,result.stderr.decode()))
        if REFERENCE_ONLY: return reference, reference
        ordinary, image = self.link(mode, [self.input], flags, output='semantic')
        self.assertEqual(ordinary.returncode == 0, success, ordinary.stderr.decode())
        self.compare(mode, [self.input], flags, success=success)
        return image, reference

    def test_F673_extern_case(self):
        for language in ['c','c++','C++']:
            self.version(f'V1 {{ global: extern "{language}" {{ foo; }}; local: *; }};', success=True)
            self.version(f'V1 {{ global: extern "{language}" {{ foo; }}; local: *; }};', 'ld.lld', success=language=='C++')

    def test_F674_anonymous_local_precedence(self):
        for mode in ['bald','ld.lld']:
            for node in ['', 'V1']:
                image, reference = self.version(node+' { global: foo; local: foo; };',mode)
                for file in [image,reference]:
                    names=self.checked(['llvm-nm','--dynamic','--defined-only',file]).decode()
                    self.assertEqual('foo' in names,mode=='bald' or bool(node))

    def test_F675_dynamic_and_parent_grammar(self):
        for mode in ['bald','ld.lld']:
            for text, accepted in [('{ global: foo; };',mode=='ld.lld'), ('{ local: foo; };',False), ('{ foo; }; { _start; };',mode=='bald'), ('{};',mode=='ld.lld'), ('{};{foo;};',False)]:
                self.version(text,mode,True,accepted)
            self.version('V1 { foo; }; V2 { _start; }; V3 { local: *; } V1 V2;',mode,success=mode=='bald')


if __name__ == '__main__':
    Scripts.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
