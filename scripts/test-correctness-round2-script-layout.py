#!/usr/bin/env python3
"""Original round-two ELF script/layout witnesses with reference and cache controls."""
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class LayoutRepairs(Audit):
    def script(self, text):
        path=self.root/'layout.ld';path.write_text(text);return ['-T',path]

    def images(self, objects, flags, flavor='ld.lld'):
        result,reference=self.link(flavor,objects,flags,output='reference',reference=True)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        normal,ordinary=self.link(flavor,objects,flags,output='ordinary')
        self.assertEqual(normal.returncode,0,normal.stderr.decode(errors='replace'))
        output,_=self.compare(flavor,objects,flags)
        return [(elf(path),path) for path in [reference,ordinary,output]]

    def symbols(self,path):
        return {parts[-1].decode():int(parts[0],16) for line in self.checked(['llvm-nm','-n',path]).splitlines() if len(parts:=line.split())==3}

    def test_F777_load_region_cursor_survives_vma_region_change(self):
        obj=self.obj('regions','.globl _start\n_start: ret\n.section .foo1,"aw"\n.quad 1\n.section .foo2,"aw"\n.quad 2\n')
        flags=self.script('MEMORY { FLASH (rx) : ORIGIN = 0x60000000, LENGTH = 1M ITCM (rwx) : ORIGIN = 0, LENGTH = 64K DTCM (rw) : ORIGIN = 0x20000000, LENGTH = 64K } SECTIONS { .text : { *(.text) } > FLASH .itcm : { *(.foo1) } > ITCM AT> FLASH .data : { *(.foo2) } > DTCM AT> FLASH _sidata = LOADADDR(.data); }')
        for image,path in self.images([obj],flags):
            self.assertEqual(self.symbols(path)['_sidata'],0x60000000+image['sections']['.text'][0][5]+8)
            self.assertEqual(image['sections']['.data'][0][3],0x20000000)

    def test_F778_common_only_description_anchors_orphans(self):
        obj=self.obj('common','.globl _start\n_start: ret\n.data\n.byte 1\n.comm q,8,8\n')
        for body in ['.text : { *(.text) } .bss : { *(COMMON) *(.bss) }','.bss : { *(COMMON) *(.bss) }']:
            for image,_ in self.images([obj],self.script('SECTIONS { '+body+' }')):
                self.assertEqual(image['sections']['.text'][0][3],0)
                self.assertEqual(image['sections']['.data'][0][3],image['sections']['.text'][0][5])
                self.assertEqual(image['sections']['.bss'][0][3],(image['sections']['.data'][0][3]+8)&~7)

    def test_F779_discarded_dynamic_tables_and_tags_stay_absent(self):
        obj=self.obj('dynamic','.globl _start\n_start: lea foo(%rip),%rax\nret\n.data\n.globl foo\nfoo: .quad foo\n')
        for flavor in ['ld.lld','bald']:
            cases=[(['.dynsym','.dynstr','.hash','.gnu.hash'],[4,0x6ffffef5])]
            if flavor=='ld.lld':cases += [(['.gnu.hash'],[0x6ffffef5]),(['.rela.dyn'],[7,8,9,0x6ffffff9])]
            for discarded,tags in cases:
                flags=[*self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } /DISCARD/ : { *('+' '.join(discarded)+') } }'),'-shared','-Bsymbolic','-z','notext','--hash-style=both']
                for image,path in self.images([obj],flags,flavor):
                    for name in discarded:self.assertNotIn(name,image['sections'])
                    dynamic=image['sections']['.dynamic'][1]
                    actual={tag for tag,value in struct.iter_unpack('<qQ',dynamic)}
                    # LLD retains fixed RELA tags at address/size zero after discard.
                    # The candidate suppresses those stale tags as well as hash tags.
                    self.assertFalse(set(tag for tag in tags if path.name!='reference' or tag in [4,0x6ffffef5])&actual)

    def test_F788_discarding_dynamic_keeps_relative_relocations(self):
        obj=self.obj('relative','.globl _start\n_start: ret\n.section .rodata,"a"\n.p2align 3\ntable: .quad _start\n.data\n.p2align 3\npointer: .quad table\n')
        for flavor in ['ld.lld','bald']:
            for names in ['.dynamic','.dynamic .dynsym .dynstr .hash .gnu.hash']:
                for packed in [[],['--pack-dyn-relocs=relr','--no-apply-dynamic-relocs'] if flavor=='ld.lld' else ['-z','pack-relative-relocs']]:
                    flags=[*self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } /DISCARD/ : { *('+names+') } }'),'-shared','-Bsymbolic','-z','notext','-z','norelro',*packed]
                    for image,_ in self.images([obj],flags,flavor):
                        self.assertNotIn('.dynamic',image['sections'])
                        self.assertFalse(any(p[0]==2 for p in image['programs']))
                        if packed:
                            words=struct.unpack('<'+'Q'*(len(image['sections']['.relr.dyn'][1])//8),image['sections']['.relr.dyn'][1])
                            self.assertEqual(sum(1 if word&1==0 else (word>>1).bit_count() for word in words),2)
                        else:
                            relocations=list(struct.iter_unpack('<QQq',image['sections']['.rela.dyn'][1]))
                            self.assertEqual(len(relocations),2)
                            self.assertTrue(all(info&0xffffffff==8 for offset,info,addend in relocations))

    def test_F782_script_initial_dot_observes_explicit_image_base(self):
        obj=self.obj('base','.globl _start\n_start: ret\n.data\n.byte 1\n')
        for image,_ in self.images([obj],[*self.script('SECTIONS { .text : { *(.text) } .data : { *(.data) } }'),'--image-base=0x80000000']):
            self.assertEqual(image['sections']['.text'][0][3],0x80000000)
            self.assertEqual(image['sections']['.data'][0][3],0x80000000+image['sections']['.text'][0][5])
        for _,path in self.images([obj],[*self.script('SECTIONS { mysym = .; }'),'--image-base=0x100000']):
            self.assertEqual(self.symbols(path)['mysym'],0x100000)

    def test_F783_nobits_reserves_lld_load_region_space(self):
        obj=self.obj('nobits','.globl _start\n_start: ret\n.bss\n.zero 6\n.section .ro,"a"\n.quad 1\n')
        flags=self.script('MEMORY { CODE (rx) : ORIGIN = 0x08000000, LENGTH = 100K DATA (rw) : ORIGIN = 0x20000000, LENGTH = 100K } SECTIONS { .text : { *(.text) } > CODE .bss : ALIGN(8) { *(.bss) } > DATA AT> CODE .ro : { *(.ro) } > CODE ro_load = LOADADDR(.ro); }')
        for image,path in self.images([obj],flags):self.assertEqual(self.symbols(path)['ro_load'],0x8000000+((image['sections']['.text'][0][5]+7)&~7)+6)

    def test_F784_data_commands_inherit_insert_and_synthetic_flags(self):
        obj=self.obj('inherit','.globl _start\n_start: movq foo@GOTPCREL(%rip),%rax\naddq foo@GOTPCREL(%rip),%rax\nret\n.data\n.globl foo\nfoo: .quad 1\n')
        for body in ['SECTIONS { .byte : { BYTE(0) } } INSERT AFTER .data;', 'SECTIONS { .byte : { BYTE(0) } } INSERT BEFORE .data;', 'SECTIONS { .text : { *(.text) } .data : { *(.data) } .got : { *(.got) } .byte : { BYTE(0) } }']:
            for image,_ in self.images([obj],[*self.script(body),'--no-relax']):
                self.assertEqual(image['sections']['.byte'][0][2]&3,3)

    def test_F786_symbols_keep_synthetic_section_type_and_address(self):
        obj=self.obj('synthetic','.globl _start\n_start: .cfi_startproc\nmovq p@GOTPCREL(%rip),%rax\nret\n.cfi_endproc\n.data\n.globl p\np: .quad p\n')
        for section,extra in [('.rela.dyn',[]),('.dynamic',[]),('.dynsym',[]),('.eh_frame',[]),('.eh_frame_hdr',['--eh-frame-hdr'])]:
            flags=[*self.script('SECTIONS { . = 0x1000; .text : { *(.text) } '+section+' : { __s = .; *('+section+') __e = .; } .data : { *(.data) } }'),'-pie','-z','norelro','--no-relax',*extra]
            for image,path in self.images([obj],flags):
                row=image['sections'][section][0];symbols=self.symbols(path)
                self.assertTrue(row[2]&2)
                self.assertGreaterEqual(row[3],0x1000)
                self.assertEqual((symbols['__s'],symbols['__e']),(row[3],row[3]+row[5]))
                self.assertTrue(any(p[0]==1 and p[3]<=row[3] and row[3]+row[5]<=p[3]+p[6] for p in image['programs']))

    def test_F785_distinct_tls_bss_sections_have_distinct_storage(self):
        obj=self.obj('tls','.globl _start\n_start: movq %fs:a@tpoff,%rax\nmovq %fs:b@tpoff,%rax\n.section .tbss,"awT",@nobits\n.globl a\na: .quad 0\n.section foo,"awT",@nobits\n.globl b\nb: .byte 0\n')
        for body in ['', '.text : { *(.text) } .tbss : { *(.tbss) } foo : { *(foo) }']:
            for image,path in self.images([obj],self.script('SECTIONS { '+body+' }')):
                self.assertEqual(next(p for p in image['programs'] if p[0]==7)[6],9)
                self.assertEqual(self.symbols(path)['b']-self.symbols(path)['a'],8)
                text=image['sections']['.text'][1]
                self.assertEqual(struct.unpack_from('<i',text,5)[0],-9)
                self.assertEqual(struct.unpack_from('<i',text,14)[0],-1)

    def test_F787_exclusions_preserve_one_input_description_order(self):
        objects=[]
        for index,sections in enumerate([[(2,1),(3,2),(1,3)],[(1,4),(2,5),(3,6)],[(1,7),(2,8),(3,9)]],1):
            objects.append(self.obj('file'+str(index),''.join('.section .foo.'+str(section)+',"a"\n.quad '+str(value)+'\n' for section,value in sections)))
        for patterns,expected in [('.foo.1 EXCLUDE_FILE(*file1.o) .foo.2',[3,4,5,7,8]),('.foo.1 EXCLUDE_FILE(*file1.o) .foo.2 EXCLUDE_FILE(*file2.o) .foo.3',[2,3,4,5,7,8,9])]:
            for image,_ in self.images(objects,self.script('SECTIONS { .foo : { *('+patterns+') } }')):
                self.assertEqual(list(struct.unpack('<'+'Q'*len(expected),image['sections']['.foo'][1])),expected)

    def test_F789_overwrite_discard_accepts_positional_use(self):
        obj=self.obj('discard','.globl _start\n_start: ret\n.section .data.1,"aw"\n.byte 1\n.section .data.2,"aw"\n.byte 2\n')
        overwrite=self.root/'overwrite.ld';overwrite.write_text('OVERWRITE_SECTIONS { /DISCARD/ : { *(.data.2) } }')
        for flags in [[],self.script('SECTIONS { /DISCARD/ : { *(.data.1) } }')]:
            for image,_ in self.images([overwrite,obj],flags):
                self.assertNotIn('.data.2',image['sections'])
            result,_=self.link('ld.lld',[overwrite,obj],flags)
            self.assertNotIn(b'did you forget -T',result.stderr)

    def test_F790_noload_inherits_lld_phdr_membership(self):
        obj=self.obj('noload','.globl _start\n_start: ret\n.data\n.quad 1\n.section .noinit,"aw",@nobits\n.zero 256\n')
        flags=self.script('PHDRS { t PT_LOAD; d PT_LOAD; } SECTIONS { . = 0x10000; .text : { *(.text) } :t .data : { *(.data) } :d .noinit (NOLOAD) : { *(.noinit) } }')
        for image,_ in self.images([obj],flags):self.assertEqual([p for p in image['programs'] if p[0]==1][-1][6],0x108)


if __name__=='__main__':unittest.main()
