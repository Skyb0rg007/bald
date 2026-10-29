#!/usr/bin/env python3
"""F620–F624: inputless sections, GC roots and LLD orphan placement."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_object, elf_symbols

class Scripts(Audit):
    def script(self, text):
        path=self.root/'script.ld';path.write_text(text);return path
    def facts(self, obj, script, flags=(), names=(), symbols=()):
        result=[]
        for flavor in ['bald','ld.lld']:
            pair=[]
            for reference in [True,False]:
                p,out=self.link(flavor,[obj],['-T',script,*flags],reference=reference)
                self.assertEqual(p.returncode,0,(flavor,reference,p.stderr))
                sections=elf(out)['sections']
                syms={r[0].decode():int(r[2],16) for r in (line.split() for line in self.checked(['nm','-P',out]).splitlines()) if len(r)>2 and r[1]!=b'U'}
                pair.append(([(name, None if name not in sections else (tuple((sections[name][0][n] & ~(1<<21)) if n==2 else sections[name][0][n] for n in [1,2,3,5]),sections[name][1])) for name in names],[(n,syms.get(n)) for n in symbols]))
            self.assertEqual(*pair,(flavor,flags,script.read_text()))
            result.append(pair[0])
        return result
    def obj_sections(self):
        return self.obj('input','.globl _start\n.text\n_start:ret\n.section .rodata,"a"\n.quad 9\n.data\n.quad 3\n.bss\n.space 8\n.section .k,"aw"\n.quad 5\n.section .foo,"aw"\n.quad 7\n.section .data.rel.ro,"aw"\n.quad 11\n')
    def test_F620_inputless_body_inherits_previous_flags(self):
        obj=self.obj_sections()
        for previous in ['.text','.data','.rodata']:
            for body in ['. += 0x10;', '. = ALIGN(0x1000);', 'marker = .; . += 8;']:
                script=self.script('SECTIONS { . = 0x400000; '+previous+' : { *('+previous+') } .gap : { '+body+' } /DISCARD/ : { *(.text .data .bss .rodata .k .foo .data.rel.ro) } }')
                self.facts(obj,script,names=[previous,'.gap'])
    def test_F620_inputless_info_does_not_change_following_body_flags_or_owner(self):
        obj=self.root/'flags.o'
        elf_object(obj,[{'name':name,'data':b'\x01','flags':flags,'type':1,'align':1}
                        for name,flags in [('.text',6),('.rw',3),('.nonalloc',0)]])
        for previous,expected in [('.text',2),('.rw',3),('.nonalloc',0)]:
            for info_inputs in [False,True]:
                for body in ['BYTE(7);','. += 1;']:
                    for partial in [False,True]:
                        script=self.script('SECTIONS { . = 0x400000; .previous : { *('+previous+') } '
                              '.info (INFO) : { '+('*(.rw)' if info_inputs else 'BYTE(1);')+' } '
                              '.tail 0x402000 : { '+body+' } tail_end = .; '
                              '/DISCARD/ : { *(.text .rw .nonalloc) } }')
                        facts=[]
                        for reference in [True,False]:
                            p,out=self.link('ld.lld',[obj],['-T',script,*(['-r'] if partial else [])],reference=reference)
                            self.assertEqual(p.returncode,0,p.stderr)
                            image=elf(out);section=image['sections']['.tail'][0]
                            self.assertEqual(section[2],1 if info_inputs and previous!='.rw' else expected)
                            symbol=elf_symbols(image)['tail_end']
                            # Native INFO input counter ownership has a separate inherited divergence.
                            facts.append((tuple(section[n] for n in [1,2,3,5]),
                                          None if info_inputs else (symbol[0],list(image['sections'])[symbol[1]])))
                        self.assertEqual(*facts,(previous,info_inputs,body,partial))

    def test_F621_empty_expression_sections_remain_effective(self):
        obj=self.obj_sections()
        for expression in ['', 'ADDR(.e)', 'LOADADDR(.e)', 'SIZEOF(.e)', 'ALIGNOF(.e)']:
            script=self.script('SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } .e ALIGN(0x1000) : { *(.absent) } .k : { *(.k) } /DISCARD/ : { *(.text .data .bss .rodata .k .foo .data.rel.ro) } } '+('value = '+expression+';' if expression else ''))
            with self.subTest(expression=expression):self.facts(obj,script,names=['.e','.k'],symbols=['value'] if expression else [])
        for declaration in ['base :', ': AT(ADDR(.e)+0x1000)', ': ALIGN(base)', 'ALIGN(base) :']:
            script=self.script(('base = '+('0x401000' if declaration=='base :' else '0x1000')+'; SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } .e '+declaration+' { *(.absent) } . = ALIGN(0x1000); .k : { *(.k) } /DISCARD/ : { *(.text .data .bss .rodata .k .foo .data.rel.ro) } } lma = LOADADDR(.k);'))
            with self.subTest(declaration=declaration):self.facts(obj,script,names=['.e','.k'],symbols=['lma'])
    def test_F622_replacing_gnu_script_owns_constructor_roots(self):
        obj=self.obj('gc','.globl _start\n.text\n_start:ret\n.section .text.f,"ax"\nf:ret\n.section .ctors,"aw"\n.quad f\n.section .init,"ax"\ncall f\n.section .myinit,"aw",@init_array\n.quad f\n.section .fini_array,"aw",@fini_array\n.quad f\n.section .preinit_array,"aw",@preinit_array\n.quad f\n.section .dtors,"aw"\n.quad f\n.section .fini,"ax"\ncall f\n.section .init_array,"aw",@init_array\n.quad f\n.section .keep,"awR"\n.quad f\n')
        for keep in [False,True]:
            body='*(.ctors .dtors .init .fini .myinit .init_array .fini_array .preinit_array)'
            script=self.script('ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text*) } .tables : { '+('KEEP('+body+')' if keep else body)+' } .keep : { *(.keep) } }')
            self.facts(obj,script,['--gc-sections'],names=['.text','.tables','.keep'])
    def test_F623_explicit_addresses_change_lld_orphan_ranks(self):
        obj=self.obj_sections()
        for flag in ['--section-start=.foo=0x700000','--section-start=.data.rel.ro=0x9000','-Tdata=0x500000','-Tbss=0x600000']:
            script=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } .bss : { *(.bss) } /DISCARD/ : { *(.k) } }')
            self.facts(obj,script,[flag],names=['.text','.rodata','.data','.bss','.foo','.data.rel.ro'])
    def test_F624_trailing_discard_does_not_anchor_orphans(self):
        obj=self.obj('orphans','.globl _start\n_start:ret\n.data\n.quad 3\n.section .orw,"aw"\n.quad 1\n.section .dropme,"aw"\n.quad 9\n')
        for memory in [False,True]:
            for discard in [False,True]:
                prefix='MEMORY { ram (rwx) : ORIGIN = 0x300000, LENGTH = 1M } ' if memory else ''
                script=self.script(prefix+'SECTIONS { '+('' if memory else '. = 0x300000; ')+'.out2 : { *(.data) } '+('> ram ' if memory else '')+('/DISCARD/ : { *(.dropme) } ' if discard else '')+'_end = .; PROVIDE(end = .); }')
                self.facts(obj,script,['-u','end'],names=['.out2','.orw','.text'],symbols=['_end','end'])

if __name__=='__main__':
    Scripts.binary=Path(sys.argv.pop(1)).resolve();unittest.main()
