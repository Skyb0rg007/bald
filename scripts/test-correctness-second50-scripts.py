#!/usr/bin/env python3
"""F1075--F1082 and F1119--F1126 linker-script provenance and layout witnesses."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = "--reference-only" in sys.argv
if REFERENCE_ONLY: sys.argv.remove("--reference-only")

BASE = '.globl _start\n.text\n_start: ret\n.data\n.quad 1\n'
PIC = '''SECTIONS { . = SIZEOF_HEADERS;
.dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) } .rela.dyn : { *(.rela*) }
.text : { *(.text) BODY } TOP
. = ALIGN(0x1000); .dynamic : { *(.dynamic) } .data : { *(.data) } .got : { *(.got) } }
'''


class Scripts(Audit):
    def link(self, *args, **kwargs):
        if REFERENCE_ONLY: kwargs["reference"] = True
        return super().link(*args, **kwargs)

    def script(self, text):
        path = self.root / 'layout.ld'
        path.write_text(text)
        return ['-T', path]

    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, path = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return path

    def image_pair(self, flavor, obj, text, flags=()):
        options = self.script(text) + list(flags)
        pair = [Elf(self.linked(flavor, [obj], options, ref, 'ref' if ref else 'out'))
                for ref in [True, False]]
        if not REFERENCE_ONLY:
            for _ in range(2): self.compare(flavor, [obj], options)
        return pair

    def relocs(self, path):
        image = elf(path)
        data = image['sections'].get('.rela.dyn', (None, b''))[1]
        return [struct.unpack_from('<QQq', data, at)[1] & 0xffffffff for at in range(0, len(data), 24)]

    def assignment(self, flavor, body, top, count):
        obj = self.obj('pointer', '.globl _start\n.text\n_start: ret\n.data\n.quad value\n')
        flags = self.script(PIC.replace('BODY', body).replace('TOP', top)) + ['-pie']
        for reference in [True, False]:
            path = self.linked(flavor, [obj], flags, reference)
            self.assertEqual(self.relocs(path).count(8), count, (flavor, body, top, reference))
        if not REFERENCE_ONLY:
            for _ in range(2): self.compare(flavor, [obj], flags)

    def test_f1075_absolute_final_bases(self):
        for expr in ['ALIGN(16)', 'ABSOLUTE(_start) + ADDR(.text) - ADDR(.text)']:
            self.assignment('ld.lld', '', f'value = {expr};', 0)

    def test_f1076_gnu_max_same_section(self):
        for expr in ['MAX(., _start)', 'MIN(., _start)']:
            self.assignment('bald', f'value = {expr};', '', 1)

    def test_f1077_lld_mask_keeps_left_base(self):
        for expr in ['_start & 0xfff', '_start & 0xffff', '_start | 1']:
            self.assignment('ld.lld', '', f'value = {expr};', 1)
            obj = self.obj('defsym-mask', '.globl _start\n.text\n_start: ret\n.data\n.quad value\n')
            for reference in [True, False]:
                path = self.linked('ld.lld', [obj], ['-pie', '--defsym=value='+expr], reference)
                self.assertEqual(self.relocs(path).count(8), 1)

    def test_f1078_lld_header_physical_address(self):
        obj = self.obj('headers', BASE)
        for image in self.image_pair('ld.lld', obj, 'SECTIONS { .text 0x10fd0 : { *(.text) } .data : { *(.data) } }'):
            for segment in image.segments:
                if segment[0] == 6 or segment[0] == 1 and segment[2] == 0:
                    self.assertEqual(segment[3], segment[4], segment)

    def test_f1079_per_class_orphan_insertions(self):
        obj = self.obj('orphans', BASE + '.section .note.foo,"a",@note\n.long 4,4,1\n.asciz "abc"\n.long 0\n.section .myexec,"ax"\nnop\n')
        pair = self.image_pair('bald', obj, 'SECTIONS { .text 0x1000 : { *(.text) } .data : { *(.data) } }')
        names = ['.text', '.myexec', '.note.foo', '.data']
        self.assertEqual([[i.sections[n][3] for n in names] for i in pair][0], [[i.sections[n][3] for n in names] for i in pair][1])

    def test_f1080_empty_input_preserves_cursor(self):
        obj = self.obj('empty', '.globl _start\n.text\n_start: ret\n.data\n.section .k,"aw"\n.quad 1\n')
        for address in ['.data 0x1000 :', '.data : ALIGN(0x1000)']:
            for image in self.image_pair('ld.lld', obj, f'SECTIONS {{ .text 0x100 : {{ *(.text) }} {address} {{ *(.data) }} .k : {{ *(.k) }} }}'):
                self.assertEqual(image.sections['.k'][3], 0x1000)

    def test_f1082_noinhibit_assert_overlap_and_region(self):
        obj = self.obj('noinhibit', BASE)
        cases = [
            ('ASSERT(0,"top-level") SECTIONS { .text 0x1000 : { *(.text) } }', True),
            ('SECTIONS { .text 0x1000 : { *(.text) ASSERT(0,"in-body"); } }', True),
            ('SECTIONS { .text 0x1000 : { *(.text) } .data 0x1000 : { *(.data) } }', True),
            ('MEMORY { r : ORIGIN = 0x1000,LENGTH = 4 } SECTIONS { .text : { *(.text) } >r .data : { *(.data) } >r }', False),
        ]
        for flavor in ['bald', 'ld.lld']:
            for script, lld_accepts in cases:
                flags = self.script(script) + ['--noinhibit-exec']
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode == 0, flavor == 'bald' or lld_accepts, (flavor, reference, script, result.stderr))
                    if result.returncode == 0:
                        self.assertTrue(path.is_file())
                        self.assertTrue(result.stderr)
                        if not reference and not REFERENCE_ONLY:
                            for _ in range(2): self.compare(flavor, [obj], flags)

    def mixed(self):
        return self.obj('mixed', BASE + '.section .pd,"aw",@progbits\n.quad 1\n.section .ia,"aw",@init_array\n.quad 2\n.section .fa,"aw",@fini_array\n.quad 3\n.section .pa,"aw",@preinit_array\n.quad 4\n.section .nb,"aw",@nobits\n.zero 8\n.section .note.a,"a",@note\n.long 4,4,1\n.asciz "abc"\n.long 0\n.section .myro,"a",@progbits\n.byte 1\n')

    def test_f1119_gnu_first_input_type(self):
        obj = self.mixed()
        for names, kind in [(['.pd','.ia'],1), (['.fa','.ia'],15), (['.pa','.ia'],16), (['.nb','.ia'],1), (['.myro','.note.a'],1)]:
            pair = self.image_pair('bald', obj, 'SECTIONS { .text 0x1000 : { *(.text) } .x : { '+ ' '.join('*('+n+')' for n in names)+' } /DISCARD/ : { *(.pd .ia .fa .pa .nb .myro .note.a) } }')
            for image in pair:
                self.assertEqual(image.sections['.x'][1], kind, names)
                if kind != 7: self.assertFalse(any(s[0] == 4 for s in image.segments))

    def test_f1120_lld_merge_to_progbits(self):
        obj = self.mixed()
        for names in [['.pd','.ia'],['.ia','.fa'],['.pa','.ia'],['.nb','.ia'],['.ia','.nb'],['.note.a','.myro']]:
            pair = self.image_pair('ld.lld', obj, 'SECTIONS { .text 0x1000 : { *(.text) } .x : { '+ ' '.join('*('+n+')' for n in names)+' } /DISCARD/ : { *(.pd .ia .fa .pa .nb .myro .note.a) } }')
            for image in pair:
                self.assertEqual(image.sections['.x'][1], 1, names)
                self.assertFalse(any(s[0] == 4 for s in image.segments))

    def test_f1121_gnu_redefinition_metadata(self):
        obj = self.obj('metadata', BASE + '.globl f,ob,ob2\n.type f,@function\nf: ret\n.size f,1\n.data\n.type ob,@object\nob: .quad 11,12\n.size ob,16\n.type ob2,@object\nob2: .quad 21,22\n.size ob2,16\n.comm cm,16,8\n')
        for text, flags in [('ob = ob2; f = 0x5000; cm = 0x7000;', []), ('', ['--defsym=ob=ob2','--defsym=f=0x5000','--defsym=cm=0x7000'])]:
            options = self.script(text) + ['-shared'] + flags
            for reference in [True, False]:
                image = Elf(self.linked('bald', [obj], options, reference))
                for dynamic in [False, True]:
                    symbols = image.symbols(dynamic)
                    for name, metadata in [('ob',(16,1)), ('f',(1,2)), ('cm',(16,1))]:
                        self.assertEqual(symbols[name][1:3], metadata, (reference,dynamic,name,symbols[name]))
                consumer = self.root / 'consumer.c'
                consumer.write_text('extern long ob[2]; int main(void){return ob[0] == 21 && ob[1] == 22 ? 0 : 99;}')
                self.checked(['gcc', '-no-pie', consumer, self.root/'out', '-Wl,-rpath,'+str(self.root), '-o', self.root/'consumer'])
                self.assertEqual(self.tool([self.root/'consumer']).returncode, 0)
                if not reference and not REFERENCE_ONLY:
                    for _ in range(2): self.compare('bald', [obj], options)
        for expression, kind in [('ob2 + 1', 1), ('ob2 - _start', 2), ('4', 2)]:
            for reference in [True, False]:
                image = Elf(self.linked('bald', [obj], self.script('f = '+expression+';') + ['-shared'], reference))
                for dynamic in [False, True]:
                    self.assertEqual(image.symbols(dynamic)['f'][1:3], (1, kind), (reference,dynamic,expression))
        for reference in [True, False]:
            image = Elf(self.linked('bald', [obj], self.script('ob = f; f = ob2;') + ['-shared'], reference))
            for dynamic in [False, True]:
                for name, size in [('f',1),('ob',16)]:
                    self.assertEqual(image.symbols(dynamic)[name][1:3], (size, 1), (reference,dynamic,name))

    def test_f1122_gnu_created_note_at_head(self):
        obj = self.obj('buildid', BASE)
        pair = self.image_pair('bald', obj, 'SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) } }', ['--build-id=0x01020304'])
        for name in ['.text','.note.gnu.build-id','.data']:
            self.assertEqual(pair[0].sections[name][3], pair[1].sections[name][3], name)

    def test_f1123_lld_load_region_alignment_padding(self):
        obj = self.obj('loadalign', BASE + '.section .d3,"aw"\n.byte 1\n.data\n.p2align 4\n.quad 1\n')
        for origin in ['0x20000','0x20004','0x20008']:
            pair = self.image_pair('ld.lld', obj, 'MEMORY { rom (rx) : ORIGIN = 0x1000,LENGTH = 64K ram (rw) : ORIGIN = '+origin+',LENGTH = 64K } SECTIONS { .text : { *(.text) } >rom .d3 : { *(.d3) } >ram AT>rom .data : { *(.data) } >ram AT>rom check = LOADADDR(.data); }')
            self.assertEqual(pair[0].symbols()['check'][0], pair[1].symbols()['check'][0], origin)

    def test_f1124_lld_tls_own_alignment(self):
        obj = self.obj('tls', BASE + '.section .tdata,"awT",@progbits\n.p2align 4\n.quad 1\n.section .tbss,"awT",@nobits\n.p2align 6\n.zero 0x50\n.bss\n.zero 8\n')
        pair = self.image_pair('ld.lld', obj, 'SECTIONS { .text 0x1000 : { *(.text) } .tdata : { *(.tdata) } .tbss : { *(.tbss) } .data : { *(.data) } .bss : { *(.bss) } }')
        for name in ['.tdata','.tbss','.data']:
            self.assertEqual(pair[0].sections[name][3], pair[1].sections[name][3], name)
        for image in pair:
            tls = next(s for s in image.segments if s[0] == 7)
            self.assertEqual((tls[3],tls[7]),(0x1010,64))

    def test_f1125_lld_segment_start_default(self):
        obj = self.obj('segment', BASE)
        pair = self.image_pair('ld.lld', obj, 'SECTIONS { . = SEGMENT_START("text-segment",0x400000)+SIZEOF_HEADERS; .text : { *(.text) } bb = SEGMENT_START("bss",0x123); }', ['--image-base=0x600000','-Tbss=0x1000'])
        for image in pair:
            self.assertEqual(image.symbols()['bb'][0],0x123)
            self.assertLess(image.sections['.text'][3],0x500000)

    def test_f1126_gnu_note_finds_readonly_fallback(self):
        obj = self.obj('notefallback', BASE + '.section .eh_frame_hdr,"a"\n.byte 1,2,3,4\n.section .ro_other,"a"\n.quad 1\n.section .note.a,"a",@note\n.p2align 3\n.long 4,4,1\n.asciz "abc"\n.long 0\n')
        pair = self.image_pair('bald', obj, 'SECTIONS { .text 0x1000 : { *(.text) } .eh_frame_hdr : { *(.eh_frame_hdr) } .ro_other : { *(.ro_other) } .data : { *(.data) } }')
        for name in ['.text','.eh_frame_hdr','.ro_other','.note.a']:
            self.assertEqual(pair[0].sections[name][3],pair[1].sections[name][3],name)


if __name__ == '__main__':
    unittest.main()
