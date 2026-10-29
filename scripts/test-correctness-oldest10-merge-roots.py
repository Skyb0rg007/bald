#!/usr/bin/env python3
"""Executable boundary checks for compact global SHF_MERGE roots."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class MergeRoots(Audit):
    reference_only = False

    def setUp(self):
        super().setUp()
        if folder := os.environ.get('BALD_OLDEST10_MERGE_FIXTURES'):
            target = Path(folder) / self._testMethodName
            self.addCleanup(lambda: shutil.copytree(self.root, target, dirs_exist_ok=True, symlinks=True))
        self.sequence = 0

    def record(self, **row):
        if path := os.environ.get('BALD_OLDEST10_MERGE_CASES'):
            with open(path, 'a') as stream:
                stream.write(json.dumps({'test': self.id(), **row}) + '\n')

    def run_image(self, flavor, objects, expected, flags=(), reference=False):
        self.sequence += 1
        result, image = self.link(flavor, objects, ['--gc-sections', '-e', '_start', *flags],
                                  reference=reference or self.reference_only,
                                  output='image-' + str(self.sequence))
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        code = self.tool([image]).returncode
        parsed = Elf(image)
        self.record(kind='execution', flavor=flavor, reference=reference,
                    effective_reference=reference or self.reference_only, code=code, expected=expected,
                    image=str(image), sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
                    rodata=parsed.section_bytes(parsed.sections['.rodata']).hex())
        self.assertEqual(code, expected, (flavor, reference, result.stderr))
        return parsed

    def test_default_versioned_merge_roots_follow_plain_and_weak_overrides(self):
        main = self.obj('start', '.text\n.globl _start\n_start: movzbl selected(%rip),%edi\nmov $60,%eax\nsyscall\n')
        for version_weak, plain in [(False, None), (False, 'weak'), (True, 'strong')]:
            version = self.obj('version-' + str(version_weak),
                '.section .rodata.version,"aMS",@progbits,1\n.asciz "DROP-PREFIX"\n' +
                ('.weak implementation\n' if version_weak else '.globl implementation\n') +
                '.type implementation,@object\nimplementation: .asciz "VERSION"\n'
                '.size implementation,.-implementation\n.symver implementation,selected@@V2\n'
                '.globl unused_merge\n.hidden unused_merge\nunused_merge: .asciz "DROP-TAIL"\n')
            providers = [version]
            if plain:
                providers.append(self.obj('plain-' + plain,
                    '.section .rodata.plain,"a",@progbits\n' +
                    ('.weak selected\n' if plain == 'weak' else '.globl selected\n') +
                    '.type selected,@object\nselected: .asciz "' + plain.upper() + '"\n.size selected,.-selected\n'))
            expected = ord('S' if plain == 'strong' else 'V')
            for order in [providers, list(reversed(providers))]:
                for flavor in ['bald', 'ld.lld']:
                    for reference in [True, False]:
                        with self.subTest(version_weak=version_weak, plain=plain, flavor=flavor, reference=reference):
                            self.run_image(flavor, [main, *order], expected, reference=reference)

    def test_icf_link_order_sources_keep_only_live_named_roots(self):
        main = self.obj('icf-start', '.text\n.globl _start\n_start: call f1\ncall f2\nmov $42,%edi\nmov $60,%eax\nsyscall\n')
        functions = []
        for number in [1, 2]:
            functions.append(self.obj('icf-f' + str(number),
                f'.section .text.f{number},"ax",@progbits\n.globl f{number}\n'
                f'.type f{number},@function\nf{number}: ret\n.size f{number},.-f{number}\n'
                f'.section .meta,"ao",@progbits,.text.f{number}\n.quad target{number}\n'
                '.section .rodata.str,"aMS",@progbits,1\n'
                f'.globl target{number}\n.hidden target{number}\ntarget{number}: .asciz "TARGET{number}"\n'))
        for icf, size in [('none', 16), ('all', 8)]:
            for reference in [True, False]:
                with self.subTest(icf=icf, reference=reference):
                    image = self.run_image('ld.lld', [main, *functions], 42,
                                           ['--icf=' + icf], reference)
                    metadata = image.section_bytes(image.sections['.meta'])
                    self.assertEqual(len(metadata), size)
                    values = [image.bytes_at(pointer, 8) for pointer in
                              struct.unpack('<' + 'Q' * (size // 8), metadata)]
                    self.assertEqual(values, [b'TARGET1\0', b'TARGET2\0'][:size // 8])
                    if not reference and not self.reference_only:
                        # F759 discards roots from the metadata source removed
                        # after ICF. LLVM conservatively retains both strings.
                        self.assertEqual(sorted(image.section_bytes(image.sections['.rodata']).split(b'\0')[:-1]),
                                         sorted(values[index][:-1] for index in range(len(values))))

    def test_global_section_symbol_preserves_relocation_addend(self):
        main = self.obj('section-start', '.text\n.globl _start\n_start: mov pointer(%rip),%rax\nmovzbl (%rax),%edi\nmov $60,%eax\nsyscall\n.data\npointer: .quad section_root+5\n')
        pool = self.obj('section-pool', '.section .rodata.str,"aMS",@progbits,1\n'
                        '.globl section_root\nsection_root: .asciz "dead"\n.asciz "LIVE"\n.asciz "tail"\n')
        # Preserve a global STT_SECTION as a valid assembler-independent input.
        parsed = Elf(pool)
        symtab = parsed.sections['.symtab']
        strings = parsed.section_bytes(parsed.headers[symtab[6]])
        data = bytearray(pool.read_bytes())
        found = False
        for at in range(symtab[4], symtab[4] + symtab[5], symtab[9]):
            name = struct.unpack_from('<I', data, at)[0]
            if Elf.string(strings, name) == 'section_root':
                data[at + 4] = (data[at + 4] & 0xf0) | 3
                found = True
        self.assertTrue(found)
        pool.write_bytes(data)
        # This unrelated named merge symbol arms the same prior raw-scan gate.
        marker = self.obj('marker', '.section .rodata.unused,"aMS",@progbits,1\n'
                          '.globl unrelated_named_merge\n.hidden unrelated_named_merge\n'
                          'unrelated_named_merge: .asciz "UNUSED"\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                with self.subTest(flavor=flavor, reference=reference):
                    self.run_image(flavor, [main, pool, marker], ord('L'), reference=reference)


if __name__ == '__main__':
    MergeRoots.binary = Path(sys.argv.pop(1)).resolve()
    MergeRoots.reference_only = '--reference-only' in sys.argv
    if MergeRoots.reference_only:
        sys.argv.remove('--reference-only')
    unittest.main()
