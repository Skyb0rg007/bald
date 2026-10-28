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

    def script(self, text, mode='bald', success=True, flags=()):
        path = self.root/'layout.ld'
        path.write_text(text)
        result, reference = self.link(mode, [self.input], ['-T', path, *flags], output='reference', reference=True)
        self.assertEqual(result.returncode == 0, success, (text, result.stderr.decode()))
        if REFERENCE_ONLY:
            return reference, reference
        ordinary, image = self.link(mode, [self.input], ['-T', path, *flags], output='semantic')
        self.assertEqual(ordinary.returncode == 0, success, ordinary.stderr.decode())
        self.compare(mode, [self.input], ['-T', path, *flags], success=success)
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
            self.script('SECTIONS { .text : { *(.text) } .bss : { *(COMMON) } }', mode)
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

    def test_F671_undeclared_phdr_memberships(self):
        for mode in ['bald','ld.lld']:
            self.script('SECTIONS { . = 0x10000; .text : { *(.text) } :ph :q .data : { *(.data) } :ph }',mode,success=mode=='ld.lld')
            self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .e : { } :ph }',mode)

    def test_F677_overlapping_sort_claims(self):
        self.input=self.obj('sort','.section .ro.w,"aw"\n.byte 0x31\n.section .ro.r,"a"\n.byte 0x32\n.section .ro.x,"ax"\n.byte 0x33\n')
        for mode in ['bald','ld.lld']:
            for patterns in ['.ro.* SORT(.ro.r)', '.ro.* SORT(.ro.x)', 'SORT(.ro.x) .ro.*', '.ro.w .ro.x SORT(.ro.r)']:
                image,reference=self.script('SECTIONS { . = 0x10000; .o : { *('+patterns+') } }',mode)
                self.assertEqual(elf(image)['sections']['.o'][1],elf(reference)['sections']['.o'][1],(mode,patterns))

    def test_F680_generated_name_table_discard(self):
        for mode in ['bald','ld.lld']:
            for pattern in ['*','.s*','.shstrtab']:
                self.script('SECTIONS { .text : { *(.text) } .data : { *(.data) } /DISCARD/ : { *('+pattern+') } }',mode,success=mode=='bald')
            self.script('SECTIONS { .text : { *(.text) } /DISCARD/ : { *(.comment) } }',mode)

    def test_F681_original_lma_overlap_is_diagnosed(self):
        self.input=self.obj('lma','.globl _start\n.text\n_start: ret\n.section .ramfunc,"ax"\n.quad 1\n.data\n.quad 2\n')
        text='MEMORY { FLASH (rx) : ORIGIN = 0x10000, LENGTH = 1M RAM (xrw) : ORIGIN = 0x20000000, LENGTH = 64K } PHDRS { flash PT_LOAD; ram PT_LOAD; } SECTIONS { .text : { *(.text) } >FLASH :flash __etext = ALIGN(4); .ramfunc : { *(.ramfunc) } >RAM AT>FLASH :ram .data : AT(__etext) { *(.data) } >RAM :ram _sidata = LOADADDR(.data); }'
        self.script(text,success=False)
        for reference in [True,False]:
            if REFERENCE_ONLY and not reference:continue
            result,_=self.link('bald',[self.input],['-T',self.root/'layout.ld','--no-check-sections'],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr.decode())

    def test_F684_orphan_inherits_empty_description_phdr(self):
        self.input=self.obj('phdr','.globl _start\n.text\n_start: movabsq $o,%rax\n.section .orw,"aw"\no: .quad 1\n')
        text='ENTRY(_start) MEMORY { FLASH (rx) : ORIGIN = 0x400000, LENGTH = 1M RAM (rwx) : ORIGIN = 0x600000, LENGTH = 1M } PHDRS { flash PT_LOAD; ram PT_LOAD; } SECTIONS { .text : { *(.text) _etext = .; } >FLASH :flash .data : AT(_etext) { *(.data) } >RAM :ram }'
        image,reference=self.script(text)
        for file in [image,reference]:
            loads=[p for p in elf(file)['programs'] if p[0]==1]
            self.assertEqual(len(loads),2)
            self.assertLess(loads[0][5],0x1000)
            self.assertEqual(loads[1][3],0x600000)

    def test_F686_gnu_text_and_empty_special_flags(self):
        self.input=self.obj('flags','.globl _start\n.text\n_start: ret\n.section .__image_copy_start,"aw"\n.globl __image_copy_start\n__image_copy_start:\n.data\n.quad 1\n')
        for mode in ['bald','ld.lld']:
            for name in ['.text','.code']:
                empty = '.data..percpu 0 : { per_cpu_start = .; . = ALIGN(0x1000); per_cpu_end = .; }' if mode=='bald' else ''
                image,reference=self.script('SECTIONS { . = 0x10000; '+name+' : { *(.__image_copy_start) *(.text) } . = ALIGN(0x1000); .data : { *(.data) } '+empty+' }',mode)
                for section in [name,*(['.data..percpu'] if empty else [])]:
                    actual,expected=elf(image)['sections'][section][0],elf(reference)['sections'][section][0]
                    self.assertEqual((actual[1],actual[2]),(expected[1],expected[2]),(mode,section))

    def test_F690_empty_got_is_orphan_anchor(self):
        self.input=self.obj('got','.globl _start\n.text\n_start: ret\n.section .rodata,"a"\n.quad 1\n.data\n.quad 3\n.section my_hooks,"aw"\n.quad 9\n.bss\n.zero 8\n')
        self.same_sections('SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } . = ALIGN(0x1000); .got : { *(.got) } }',['.data','my_hooks','.bss'])

    def test_F679_orphan_between_overlay_members(self):
        self.input=self.obj('overlay','.section .rodata,"a"\n.quad 1\n.section .orph,"a"\n.byte 7\n.section .ovl2,"ax"\n.quad 2\n')
        text='SECTIONS { .text : { *(.text) } OVERLAY 0x2000 : AT(0x5000) { .o1 { *(.rodata) } .o2 { *(.ovl2) } } }'
        self.same_sections(text,['.o1','.o2','.orph'])
        self.script(text,'ld.lld',success=False)

    def test_F683_script_roots_and_live_alias_edges(self):
        for uses in [False,True]:
            for declaration in ['PROVIDE(alias = f);','PROVIDE_HIDDEN(alias = f);','alias = f;','alias = DEFINED(f);']:
                self.input=self.obj('gc','.globl _start\n.text\n_start: ret\n'+('.quad alias\n' if uses else '')+'.section .text.f,"ax"\n.globl f\nf: ret\n')
                for mode in ['bald','ld.lld']:
                    image,reference=self.script('ENTRY(_start) SECTIONS { . = 0x10000; '+declaration+' .text : { *(.text*) } }',mode,flags=['--gc-sections'])
                    self.assertEqual(self.symbols(image),self.symbols(reference),(mode,uses,declaration))
        # A reference in a discarded input must not activate an alias edge.
        self.input=self.obj('dead','.globl _start\n.text\n_start: ret\n.section .text.dead,"ax"\n.quad alias\n.section .text.f,"ax"\n.globl f\nf: ret\n')
        image,reference=self.script('ENTRY(_start) PROVIDE(alias = f); SECTIONS { . = 0x10000; .text : { *(.text*) } }',flags=['--gc-sections'])
        self.assertEqual(self.symbols(image),self.symbols(reference))
        self.input=self.obj('entry','.section .text.a,"ax"\n.globl startup\nstartup: ret\n.section .text.b,"ax"\n.globl other\nother: ret\n')
        for mode in ['bald','ld.lld']:
            image,reference=self.script('ENTRY(phys) phys = ABSOLUTE(startup - 0x1000); SECTIONS { . = 0x10000; .text : { *(.text*) } }',mode,flags=['--gc-sections'])
            self.assertEqual(self.symbols(image),self.symbols(reference))
        # Defsym aliases remain roots in LLD; GNU needs an actual use.
        for mode in ['bald','ld.lld']:
            image,reference=self.script('ENTRY(startup) SECTIONS { . = 0x10000; .text : { *(.text*) } }',mode,flags=['--gc-sections','--defsym','alias=other'])
            self.assertEqual(self.symbols(image),self.symbols(reference))

    def test_F687_relro_forward_plt_offset(self):
        library=self.obj('provider','.globl f\n.text\nf: ret\n.globl v\n.data\nv: .quad 1\n')
        dso=self.root/'libprovider.so'
        self.checked(['ld','-shared',library,'-o',dso])
        self.input=self.obj('calls','.globl _start\n_start: call f@PLT\nmovq v@GOTPCREL(%rip),%rax\nret\n.section .data.rel.ro,"aw"\n.quad 1,2,3\n.data\n.quad 4\n')
        for shared in [False,True]:
            flags=['-z','relro',*(['-shared'] if shared else ['-dynamic-linker','/lib64/ld-linux-x86-64.so.2'])]
            script=self.checked(['ld','--verbose',*(['-shared'] if shared else [])]).decode().split('==================================================')[1]
            path=self.root/'default.ld';path.write_text(script)
            for now in [False,True]:
                options=[*flags,*(['-z','now'] if now else []),'-T',path]
                ref,expected=self.link('bald',[self.input,dso],options,output='reference',reference=True)
                self.assertEqual(ref.returncode,0,ref.stderr.decode())
                if REFERENCE_ONLY:continue
                actual,image=self.link('bald',[self.input,dso],options,output='semantic')
                self.assertEqual(actual.returncode,0,actual.stderr.decode())
                a,b=self.section_addresses(image),self.section_addresses(expected)
                for name in ['.data.rel.ro','.dynamic','.got','.got.plt','.data']:
                    self.assertEqual(a[name],b[name],(shared,now,name))
                self.compare('bald',[self.input,dso],options)

    def test_F689_note_orphan_membership_and_output_types(self):
        for alignment in [None,4,8]:
            source='.globl _start\n.text\n_start: ret\n.section .rodata,"a"\n.quad 1\n.section .note.k,"a",@note\n.balign 4\n.long 4,4,1\n.asciz "ABC"\n.long 7\n.section .ro2,"a"\n.quad 2\n'
            if alignment:source+='\n.section .orph_note,"a",@note\n.balign '+str(alignment)+'\n.long 4,4,1\n.asciz "XYZ"\n.long 8\n'
            self.input=self.obj('notes',source)
            text='PHDRS { text PT_LOAD FILEHDR PHDRS; note PT_NOTE; } SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } :text .notes : { KEEP(*(.note.k)) } :text :note .rodata : { *(.rodata) } .ro2 : { *(.ro2) } :text }'
            image,reference=self.script(text)
            actual,expected=elf(image),elf(reference)
            self.assertEqual([p for p in actual['programs'] if p[0]==4],[p for p in expected['programs'] if p[0]==4])
            for name in ['.notes','.rodata',*(['.orph_note'] if alignment else [])]:
                self.assertEqual(actual['sections'][name][0][1],expected['sections'][name][0][1])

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
