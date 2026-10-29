#!/usr/bin/env python3
"""Independent script/PHDR/LMA regressions for ten remaining correctness IDs."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Scripts(Audit):
    reference_only = False

    def linked(self, flavor, objects, flags=(), reference=False, output='out', warm=False):
        result, image = self.link(flavor, objects, flags, reference=reference or self.reference_only,
                                  output=output, warm=warm and not self.reference_only)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Elf(image)

    def script(self, text, name='layout.ld'):
        path = self.root / name
        path.write_text(text + '\n')
        return path

    @staticmethod
    def loads(image):
        return [tuple(p[1:]) for p in image.segments if p[0] == 1]

    @staticmethod
    def lma(image, name):
        section = image.sections[name]
        # Explicit LOAD duplicates may intentionally have different physical addresses.
        return [p[4] + section[4] - p[2] for p in image.segments
                if p[0] == 1 and p[2] <= section[4] and section[4] + section[5] <= p[2] + p[5]]

    def pair(self, flavor, objects, flags):
        expected = self.linked(flavor, objects, flags, reference=True, output='reference')
        actual = self.linked(flavor, objects, flags, output='candidate')
        return expected, actual

    def assert_rom_equal(self):
        for name in ['reference', 'candidate']:
            self.checked(['objcopy', '-O', 'binary', self.root / name, self.root / (name + '.bin')])
        self.assertEqual((self.root / 'candidate.bin').read_bytes(),
                         (self.root / 'reference.bin').read_bytes())

    def test_f1239_lld_cli_defsym_defined_at_every_script_phase(self):
        obj = self.obj('entry', '.globl _start\n_start:ret\n')
        for body in [False, True]:
            for guard in [False, True]:
                assignment = 'chosen = DEFINED(option) ? 3 : ' + ('1 / .' if guard else '1') + ';'
                text = 'SECTIONS { . = 0x400000; .text : { *(.text) ' + (assignment if body else '') + ' } ' + ('' if body else assignment) + ' }'
                script = self.script(text)
                for partial in [[], ['-r']]:
                    for flags in [[*partial, '--defsym=option=3', '-T', script],
                                  [*partial, '-T', script, '--defsym', 'option=3']]:
                        expected, actual = self.pair('ld.lld', [obj], flags)
                        self.assertEqual(actual.symbols()['chosen'][0], expected.symbols()['chosen'][0])
                        self.assertEqual(actual.symbols()['chosen'][0], 3)
        script = self.script('SECTIONS { .text : { *(.text) } chosen = DEFINED(option) ? 3 : 1; }')
        for flags in [['--defsym=option=3', '-T', script], ['-T', script, '--defsym=option=3']]:
            expected, actual = self.pair('bald', [obj], flags)
            self.assertEqual(actual.symbols()['chosen'][0], expected.symbols()['chosen'][0])

    def test_f1240_memory_sees_cli_names_independent_of_order(self):
        obj = self.obj('entry', '.globl _start\n_start:ret\n')
        script = self.script('MEMORY { R : ORIGIN = DEFINED(foo) ? 0x400000 : 0x800000, LENGTH = 0x1000 } SECTIONS { .text : { chosen = .; *(.text) } > R }')
        for flavor in ['bald', 'ld.lld']:
            for flags in [['--defsym=foo=7', '-T', script], ['-T', script, '--defsym', 'foo=7']]:
                expected, actual = self.pair(flavor, [obj], flags)
                self.assertEqual(actual.symbols()['chosen'][0], expected.symbols()['chosen'][0])
                self.assertEqual(actual.sections['.text'][3], 0x400000)

    def test_f1242_gnu_empty_backend_tables_reset_writable_lma(self):
        obj = self.obj('entry', '.globl _start\n_start:.space 12,0x90\n.data\n.byte 7\n.section .tail,"aw"\n.byte 3\n')
        for region in [False, True]:
            for address in ['', '0x4000']:
                prefix = 'MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 0x10000 } ' if region else ''
                suffix = ' > ram' if region else ''
                text = prefix + f'SECTIONS {{ .text 0x1000 : AT(0x2000) {{ *(.text) }}{suffix} .data {address} : {{ *(.data) }}{suffix} .tail : {{ *(.tail) }}{suffix} }}'
                expected, actual = self.pair('bald', [obj], ['-T', self.script(text)])
                for name in ['.text', '.data', '.tail']:
                    self.assertEqual(actual.sections[name][3], expected.sections[name][3])
                    self.assertEqual(self.lma(actual, name), self.lma(expected, name), name)
                for name in ['.tail']:
                    self.assertIn(actual.sections[name][3], self.lma(actual, name))
                self.assert_rom_equal()

    def test_f1262_insert_relro_plan_matches_emitted_headers(self):
        for name in ['.init_array', '.fini_array', '.data.rel.ro']:
            obj = self.obj('entry', '.globl _start\n_start:ret\n.section ' + name + ',"aw"\n.quad 0xaa\n')
            for address in ['', 'ADDR(.text) + SIZEOF(.text)']:
                script = self.script('SECTIONS { ' + name + ' ' + address + ' : { *(' + name + ') } } INSERT AFTER .text;')
                for flags in [[], ['-static'], ['-z', 'norelro']]:
                    expected, actual = self.pair('bald', [obj], [*flags, '-T', script])
                    self.assertEqual(sum(p[0] == 0x6474e552 for p in actual.segments),
                                     sum(p[0] == 0x6474e552 for p in expected.segments))
                    self.assertTrue(any(p[0] == 1 and p[1] & 3 == 3 for p in actual.segments))
                    self.assertEqual(actual.section_bytes(actual.sections[name]), b'\xaa' + bytes(7))

    def phdr_script(self, at=True, reverse=False):
        return self.script('PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD ' + ('AT(0x900000)' if at is True else ('AT(' + at + ')' if at else '')) + '; both PT_LOAD; } SECTIONS { rom = 0x900000; . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text . = ALIGN(0x1000); .data : { *(.data) } ' + (':both :data' if reverse else ':data :both') + ' }')

    def test_f1268_lld_keeps_every_named_load_membership(self):
        obj = self.obj('entry', '.globl _start\n_start:ret\n.data\n.long 0x11223344\n')
        for at in [False, True]:
            for reverse in [False, True]:
                expected, actual = self.pair('ld.lld', [obj], ['-T', self.phdr_script(at, reverse)])
                self.assertEqual(len(self.loads(actual)), 3)
                self.assertEqual(self.loads(actual), self.loads(expected))
                self.assertEqual(actual.sections['.data'][4], expected.sections['.data'][4])

    def test_f1269_gnu_first_named_load_owns_initialized_bytes(self):
        obj = self.obj('entry', '.globl _start\n_start:ret\n.data\n.long 0x11223344\n')
        for address in ['0x900000', '0x8ff000 + 0x1000', 'rom', '0x1000']:
            for reverse in [False, True]:
                expected, actual = self.pair('bald', [obj], ['-T', self.phdr_script(address, reverse)])
                self.assertEqual(self.loads(actual), self.loads(expected))
                self.assertEqual(actual.sections['.data'][4], expected.sections['.data'][4])
                for a, e in zip([p for p in actual.segments if p[0] == 1],
                                [p for p in expected.segments if p[0] == 1]):
                    # ELF header fields outside the LOAD table may legitimately differ.
                    if a[4] == 0x900000:
                        self.assertEqual(actual.data[a[2]:a[2] + 4], expected.data[e[2]:e[2] + 4])

    def test_f1270_lld_inherited_lma_keeps_exact_unaligned_distance(self):
        obj = self.obj('entry', '.globl _start\n_start:ret\n.data\n.byte 1,2,3\n.section .data2,"aw"\n.p2align 3\n.quad 0x4444\n')
        for align in ['', 'ALIGN(64)']:
            script = self.script('SECTIONS { . = 0x1000; .text : { *(.text) } .data 0x8000 : AT(ADDR(.text) + SIZEOF(.text)) { *(.data) } .data2 : ' + align + ' { *(.data2) } l2 = LOADADDR(.data2); }')
            for flavor in ['bald', 'ld.lld']:
                expected, actual = self.pair(flavor, [obj], ['-T', script])
                self.assertEqual(actual.symbols()['l2'][0], expected.symbols()['l2'][0])
                self.assertEqual(self.lma(actual, '.data2'), self.lma(expected, '.data2'))
                self.assertEqual(len(self.loads(actual)), len(self.loads(expected)))
                self.assert_rom_equal()

    def overlay_obj(self, data_size=1, third=True):
        return self.obj('overlay', '.globl _start\n_start:ret\n.section .ov1,"ax"\n.byte 1,1,1\n.section .ov2,"ax"\n.byte 2,2,2,2,2\n' + ('.section .ov3,"ax"\n.byte 3\n' if third else '') + '.data\n.space ' + str(data_size) + ',9\n')

    def test_f1271_lld_overlay_region_advances_by_maximum(self):
        obj = self.overlay_obj()
        for address in ['', '0x20000000']:
            script = self.script('MEMORY { ROM : ORIGIN = 0x1000, LENGTH = 0x1000 RAM : ORIGIN = 0x20000000, LENGTH = 0x1000 } SECTIONS { .text : { *(.text) } > ROM OVERLAY ' + address + ' : { .o1 { *(.ov1) } .o2 { *(.ov2) } .o3 { *(.ov3) } } > RAM .data : { *(.data) } > RAM }')
            expected, actual = self.pair('ld.lld', [obj], ['-T', script])
            self.assertEqual(actual.sections['.data'][3], expected.sections['.data'][3])
            self.assertEqual(actual.sections['.data'][3], 0x20000005)

    def test_f1272_gnu_overlay_closing_dot_controls_lma_and_overlap(self):
        for size in [1, 4]:
            obj = self.overlay_obj(size, False)
            script = self.script('SECTIONS { . = 0x1000; .text : { *(.text) } OVERLAY 0x20000 : AT(0x1100) { .o1 { *(.ov1) } .o2 { *(.ov2) } } .data : { *(.data) } lx = LOADADDR(.data); }')
            expected, actual = self.pair('bald', [obj], ['-T', script])
            self.assertEqual(actual.symbols()['lx'][0], expected.symbols()['lx'][0])
            self.assertEqual(self.lma(actual, '.data'), self.lma(expected, '.data'))
            self.assert_rom_equal()
        script = self.script('MEMORY { ROM : ORIGIN = 0x1000, LENGTH = 0x1000 RAM : ORIGIN = 0x20000000, LENGTH = 0x1000 } SECTIONS { .text : { *(.text) } > ROM OVERLAY : { .o1 { *(.ov1) } .o2 { *(.ov2) } } > RAM .data : { *(.data) } > RAM }')
        obj = self.overlay_obj(1, False)
        expected, _ = self.link('bald', [obj], ['-T', script], reference=True)
        actual, _ = self.link('bald', [obj], ['-T', script], reference=self.reference_only)
        self.assertNotEqual(expected.returncode, 0)
        self.assertNotEqual(actual.returncode, 0)
        self.assertIn(b'overlap', actual.stderr.lower())

    def test_f1273_lld_preserves_script_order_for_backwards_vmas(self):
        obj = self.obj('entry', '.globl _start\n_start:movl $1,v(%rip);ret\n.data\nv:.long 0\n')
        for dot in ['. - 0x100', '0x1000', '0x8ffb', '0x8000']:
            script = self.script('SECTIONS { . = 0x10000; .text : { *(.text) } . = ' + dot + '; .data : { *(.data) } }')
            expected, actual = self.pair('ld.lld', [obj], ['-T', script])
            self.assertEqual(self.loads(actual), self.loads(expected))
            for name in ['.text', '.data']:
                self.assertEqual(actual.sections[name][3:6], expected.sections[name][3:6])
            self.assertGreater(actual.sections['.data'][4], actual.sections['.text'][4])

    def test_retained_script_edit_restores_exact_fresh_and_null_outputs(self):
        if self.reference_only:
            self.skipTest('candidate-only retained route proof')
        obj = self.obj('entry', '.globl _start\n_start:ret\n.data\n.byte 1,2,3\n.section .data2,"aw"\n.p2align 3\n.quad 0x4444\n')
        script = self.script('SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } .data2 : { *(.data2) } }')
        for flavor in ['bald', 'ld.lld']:
            for text in [
                'SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } .data2 : { *(.data2) } }',
                'SECTIONS { .text 0x400000 : { *(.text) } .data 0x800000 : AT(0x1001) { *(.data) } .data2 : { *(.data2) } l2 = LOADADDR(.data2); }',
            ]:
                script.write_text(text)
                image, _ = self.compare(flavor, [obj], ['-T', script])
                expected = self.linked(flavor, [obj], ['-T', script], reference=True, output='oracle')
                if 'l2' in expected.symbols():
                    self.assertEqual(Elf(image).symbols()['l2'][0], expected.symbols()['l2'][0])
                image, stderr = self.compare(flavor, [obj], ['-T', script])
                self.assertIn('bald: null-link:', stderr)


if __name__ == '__main__':
    Scripts.reference_only = '--reference-only' in sys.argv
    if Scripts.reference_only:
        sys.argv.remove('--reference-only')
    Scripts.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
