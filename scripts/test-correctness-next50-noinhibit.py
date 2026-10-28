#!/usr/bin/env python3
"""F1143 reference parity for recoverable ELF errors and malformed-input controls."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
SPLIT = '--split' in sys.argv
if SPLIT:
    sys.argv.remove('--split')


class NoInhibit(Audit):
    def setUp(self):
        super().setUp()
        if SPLIT:
            for flavor in ['bald', 'ld.lld']:
                (self.root / flavor).unlink()
                (self.root / flavor).symlink_to(self.binary.parent / 'bald-elf')

    def symbols(self, path):
        image = elf(path)
        sections = image['sections']
        table, data = sections['.symtab']
        rows = list(sections.values())
        strings = next(content for header, content in rows if header[1] == 3 and header[4] == image['sections']['.strtab'][0][4])
        found = {}
        for offset in range(0, len(data), 24):
            name, kind, other, section, value, size = struct.unpack_from('<IBBHQQ', data, offset)
            label = strings[name:].split(b'\0', 1)[0].decode()
            found[label] = (value, size, section)
        return found

    def kept(self, flavor, objects, flags, reference, *, gnu_error=True):
        failed, _ = self.link(flavor, objects, flags, output='refused', reference=reference)
        self.assertNotEqual(failed.returncode, 0, failed.stderr.decode())
        result, image = self.link(flavor, objects, [*flags, '--noinhibit-exec'], output='kept', reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertTrue(image.is_file())
        if flavor == 'ld.lld':
            self.assertIn('warning', result.stderr.decode())
        elif not reference and gnu_error:
            self.assertIn('error', result.stderr.decode())
        return image, result.stderr.decode()

    def test_duplicate_definitions_keep_first_runtime_definition(self):
        entry = self.obj('entry', '.globl _start\n_start:call dup\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        first = self.obj('first', '.globl dup\ndup:mov $11,%eax\nret\n')
        later = self.obj('later', '.globl dup\ndup:mov $22,%eax\nret\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                # GNU's duplicate diagnostic has no severity word; F594 permits
                # the candidate's warning. Keep the diagnostic-class/runtime checks.
                image, diagnostic = self.kept(flavor, [entry, first, later], [], reference, gnu_error=False)
                self.assertTrue('duplicate' in diagnostic or 'multiple definition' in diagnostic, diagnostic)
                self.assertEqual(self.tool([image]).returncode, 11)

    def test_textrel_policy_matches_each_driver_records_and_flags(self):
        obj = self.obj('textrel', '.text\n.globl f\nf:movabs $g,%rax\nret\n.data\n.globl g\ng:.quad 0\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                image, _ = self.kept(flavor, [obj], ['-shared', '-z', 'text'], reference)
                sections = elf(image)['sections']
                entries = [struct.unpack_from('<qQ', sections['.dynamic'][1], at) for at in range(0, len(sections['.dynamic'][1]), 16)]
                textrel = any(tag == 22 or tag == 30 and value & 4 for tag, value in entries)
                self.assertEqual(textrel, flavor == 'bald')
                relocs = sections.get('.rela.dyn', (None, b''))[1]
                if flavor == 'bald':
                    self.assertEqual(len(relocs), 24)
                    self.assertEqual(struct.unpack_from('<Q', relocs, 8)[0] & 0xffffffff, 1)
                else:
                    self.assertEqual(relocs, b'')
                    self.assertEqual(sections['.text'][1][2:10], bytes(8))

        for reference in [True, False]:
            result, image = self.link('ld.lld', [obj], ['-shared', '-z', 'notext', '--noinhibit-exec'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(len(elf(image)['sections']['.rela.dyn'][1]), 24)

    def test_lld_preemptible_pc32_warns_and_preserves_original_field(self):
        obj = self.obj('relative', '.text\n.globl f\nf:mov g(%rip),%eax\nret\n.data\n.globl g\ng:.quad 7\n')
        for reference in [True, False]:
            image, diagnostic = self.kept('ld.lld', [obj], ['-shared'], reference)
            self.assertIn('PC32', diagnostic)
            symbols = self.symbols(image)
            header, text = elf(image)['sections']['.text']
            offset = symbols['f'][0] - header[3] + 2
            field = int.from_bytes(text[offset:offset + 4], 'little', signed=True)
            self.assertEqual(field, 0)
            self.assertFalse(elf(image)['sections'].get('.rela.dyn', (None, b''))[1])

    def test_lld_strong_undefined_pc32_warns_and_exports_original_binding(self):
        obj = self.obj('undefined', '.text\n.globl f\nf:mov undef_data(%rip),%eax\nret\n')
        for reference in [True, False]:
            image, diagnostic = self.kept('ld.lld', [obj], ['-shared', '-z', 'defs'], reference)
            self.assertIn('undefined symbol', diagnostic)
            self.assertIn('PC32', diagnostic)
            self.assertEqual(self.symbols(image)['undef_data'][2], 0)
            self.assertFalse(elf(image)['sections'].get('.rela.dyn', (None, b''))[1])

    def test_lld_narrow_absolute_pic_fields_warn_and_keep_original_bytes(self):
        obj = self.obj('narrow-pic', '.text\n.globl f\nf:movq $g+3,%rax\nret\n.data\n.long g+3\n.short g+5\n.byte g+7\n.globl g\ng:.quad 7\n')
        for reference in [True, False]:
            image, diagnostic = self.kept('ld.lld', [obj], ['-shared'], reference)
            self.assertIn('R_X86_64_32', diagnostic)
            self.assertIn('R_X86_64_32S', diagnostic)
            self.assertEqual(elf(image)['sections']['.text'][1][3:7], bytes(4))
            self.assertEqual(elf(image)['sections']['.data'][1][:7], bytes(7))
            self.assertFalse(elf(image)['sections'].get('.rela.dyn', (None, b''))[1])

    def test_pc32_overflow_writes_truncated_inspection_displacement(self):
        entry = self.obj('entry', '.globl _start\n_start:jmp far\n.section .far,"ax",@progbits\n.globl far\nfar:ret\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                image, diagnostic = self.kept(flavor, [entry], ['-Ttext=0x400000', '--section-start=.far=0x90000000'], reference)
                symbols = self.symbols(image)
                header, text = elf(image)['sections']['.text']
                at = symbols['_start'][0] - header[3] + 1
                self.assertEqual(int.from_bytes(text[at:at + 4], 'little'), (symbols['far'][0] - symbols['_start'][0] - 5) & 0xffffffff)

    def test_small_absolute_overflows_keep_low_field_bits(self):
        obj = self.obj('absolute', '.globl _start\n_start:ret\n.data\n.byte far\n.short far\n.long far\n')
        absolute = self.obj('far', '.globl far\n.set far,0x100000001\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                image, _ = self.kept(flavor, [obj, absolute], [], reference)
                self.assertEqual(elf(image)['sections']['.data'][1], b'\x01\x01\x00\x01\x00\x00\x00')

    def test_merge_first_debug_overflow_keeps_low_word(self):
        text = '.text\n.globl _start\n_start:ret\n.section .rodata.str1.1,"aMS",@progbits,1\nmerge_label:\n'
        text += ''.join(f'.asciz "string{index:05}"\n' for index in range(65536))
        text += '.section .debug_probe,"",@progbits\n.long merge_label\n'
        obj = self.obj('merged', text)
        for flavor, flags in [('ld.lld', ['--image-base=0x100000000']), ('bald', ['-Ttext=0x100001000'])]:
            for reference in [True, False]:
                image, _ = self.kept(flavor, [obj], flags, reference)
                value = self.symbols(image)['merge_label'][0]
                self.assertGreater(value, 0xffffffff)
                field = elf(image)['sections']['.debug_probe'][1]
                self.assertEqual(int.from_bytes(field, 'little'), value & 0xffffffff)

    def test_lld_absolute_pie_pc_errors_keep_applied_reference_bytes(self):
        absolute = self.obj('absolute-pie-definition', '.globl absolute_target\n.set absolute_target,0x1234\n')
        for expression in ['call absolute_target', '.byte 0xe8; .long absolute_target-.-4']:
            obj = self.obj('absolute-pie-use', '.text\n.globl _start\n_start:'+expression+'\n')
            flags = ['-pie', '-Ttext=0x10000']
            fields = []
            for reference in [True, False]:
                image, diagnostic = self.kept('ld.lld', [obj, absolute], flags, reference)
                self.assertIn('absolute', diagnostic)
                text = elf(image)['sections']['.text'][1]
                expected = b'\xe8' + ((0x1234-0x10000-5) & 0xffffffff).to_bytes(4, 'little')
                self.assertEqual(text[:5], expected)
                fields.append(text[:5])
                self.assertFalse(elf(image)['sections'].get('.rela.dyn', (None, b''))[1])
                gnu, _ = self.link('bald', [obj, absolute], [*flags, '--noinhibit-exec'], reference=reference)
                self.assertNotEqual(gnu.returncode, 0, gnu.stderr.decode())
            self.assertEqual(fields[0], fields[1])

    def test_lld_shared_local_exec_tls_errors_keep_original_fields(self):
        for width in [32, 64]:
            for binding in ['.globl tls', '.globl tls\n.hidden tls', '']:
                literal = 0x11223344 if width == 32 else 0x1122334455667788
                word = '.long' if width == 32 else '.quad'
                source = f'.text\n.globl _start\n_start:ret\n.data\nfield:{word} {literal}\n.reloc field,R_X86_64_TPOFF{width},tls\n.section .tdata,"awT",@progbits\n{binding}\ntls:.quad 7\n'
                obj = self.obj('local-exec-shared', source)
                fields = []
                for reference in [True, False]:
                    image, diagnostic = self.kept('ld.lld', [obj], ['-shared'], reference)
                    self.assertIn('TPOFF'+str(width), diagnostic)
                    data = elf(image)['sections']['.data'][1]
                    self.assertEqual(data, literal.to_bytes(width // 8, 'little'))
                    fields.append(data)
                    self.assertFalse(elf(image)['sections'].get('.rela.dyn', (None, b''))[1])
                    ordinary, _ = self.link('bald', [obj], ['-shared'], reference=reference)
                    self.assertNotEqual(ordinary.returncode, 0, ordinary.stderr.decode())
                    if width == 32 or not reference:
                        gnu, _ = self.link('bald', [obj], ['-shared', '--noinhibit-exec'], reference=reference)
                        self.assertNotEqual(gnu.returncode, 0, gnu.stderr.decode())
                self.assertEqual(fields[0], fields[1])

    def test_lld_image_base_check_is_recoverable(self):
        obj = self.obj('entry', '.globl _start\n_start:ret\n')
        for reference in [True, False]:
            image, diagnostic = self.kept('ld.lld', [obj], ['-Ttext=0x1000'], reference)
            self.assertIn('image base', diagnostic)
            self.assertEqual(elf(image)['sections']['.text'][0][3], 0x1000)

    def test_gnu_preemptible_pc32_remains_a_fatal_reference_refusal(self):
        obj = self.obj('relative', '.text\n.globl f\nf:mov g(%rip),%eax\nret\n.data\n.globl g\ng:.quad 7\n')
        for reference in [True, False]:
            for flags in [[], ['--fatal-warnings']]:
                result, _ = self.link('bald', [obj], ['-shared', '--noinhibit-exec', *flags], reference=reference)
                self.assertNotEqual(result.returncode, 0)

    def test_malformed_object_bounds_remain_fatal(self):
        obj = self.obj('bad', '.globl _start\n_start:movabs $_start,%rax\nret\n.data\n.quad _start\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], ['--noinhibit-exec'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                start = self.symbols(image)['_start'][0]
                self.assertEqual(int.from_bytes(elf(image)['sections']['.text'][1][2:10], 'little'), start)
                self.assertEqual(int.from_bytes(elf(image)['sections']['.data'][1], 'little'), start)
        data = bytearray(obj.read_bytes())
        struct.pack_into('<Q', data, 40, (1 << 64) - 1)
        obj.write_bytes(data)
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                for flags in [[], ['--fatal-warnings']]:
                    result, _ = self.link(flavor, [obj], ['--noinhibit-exec', *flags], reference=reference)
                    self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
