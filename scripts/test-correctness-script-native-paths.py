#!/usr/bin/env python3
"""F289: native INPUT/GROUP/INCLUDE/SEARCH_DIR paths and retained-link proofs."""
import os
import struct
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from script_support import require_linux_x86_64


class NativeScripts(Audit):
    def setUp(self):
        require_linux_x86_64(self)
        super().setUp()
        self.entry = self.obj('entry', '.text\n.globl _start\n_start: call value; mov %eax,%edi; mov $60,%eax; syscall\n')
        self.objects = {value: self.obj('value' + str(value),
            '.text\n.globl value\nvalue: mov $' + str(value) + ',%eax; ret\n')
            for value in [11, 22, 99]}
        self.source = self.root / 'input.ld'

    def check_link(self, flavor, expected, retain=True):
        flags = ['--section-start=.text=0x400000', '-T', self.source]
        result, reference = self.link(flavor, [], flags, output='reference', reference=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        if retain:
            image, _ = self.compare(flavor, [], flags)
        else:
            result, image = self.link(flavor, [], flags)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.tool([image]).returncode, expected)
        for path in [image, reference]:
            elf = Elf(path)
            address = elf.symbols()['value'][0]
            self.assertEqual(elf.bytes_at(address, 6), b'\xb8' + expected.to_bytes(4, 'little') + b'\xc3')
        return image

    def test_input_group_include_native_bytes_and_edits(self):
        for flavor in ['bald', 'ld.lld']:
            for name in [b'prefix\xff.o', b'\xc3prefix.o', b'unicode\xc3\xa9.o', b'plain.o']:
                selected = self.root / os.fsdecode(name)
                replacement = self.root / name.decode('utf8', 'replace')
                if replacement != selected:
                    replacement.write_bytes(self.objects[99].read_bytes())
                for directive in [b'INPUT', b'GROUP']:
                    for layout in [False, True]:
                        for included in [False, True]:
                            for absolute in [False, True]:
                                operand = os.fsencode(selected) if absolute else name
                                # Alternate quoted/unquoted paths; both must preserve raw bytes.
                                if included or not name.isascii():
                                    operand = b'"' + operand + b'"'
                                body = directive + b'(entry.o ' + operand + b')\n'
                                if layout:
                                    body += b'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
                                if included:
                                    include_name = b'child\xff.ld'
                                    child = self.root / os.fsdecode(include_name)
                                    child.write_bytes(b'/*\xc3 ignored*/\n' + body)
                                    self.source.write_bytes(b'INCLUDE "' + include_name + b'"\n')
                                else:
                                    self.source.write_bytes(body)
                                for value in [11, 22]:
                                    selected.write_bytes(self.objects[value].read_bytes())
                                    self.check_link(flavor, value)

    def test_native_search_directories_and_missing_input_preservation(self):
        for flavor in ['bald', 'ld.lld']:
            directory = self.root / os.fsdecode(b'library\xff')
            directory.mkdir(exist_ok=True)
            decoy = self.root / 'library\ufffd'
            decoy.mkdir(exist_ok=True)
            self.checked(['llvm-ar', 'rcs', decoy / 'libchosen.a', self.objects[99]])
            self.source.write_bytes(b'SEARCH_DIR("' + os.fsencode(directory) + b'") GROUP(entry.o -lchosen)\n')
            for value in [11, 22]:
                archive = directory / 'libchosen.a'
                archive.unlink(missing_ok=True)
                self.checked(['llvm-ar', 'rcs', archive, self.objects[value]])
                image = self.check_link(flavor, value)
            before = image.read_bytes()
            self.source.write_bytes(b'INPUT(entry.o "missing\xff.o")\n')
            result, failed = self.link(flavor, [], ['--section-start=.text=0x400000', '-T', self.source], warm=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b'panicked', result.stderr)
            self.assertEqual(failed.read_bytes(), before)

    def test_native_shared_object_needed_name_and_runtime(self):
        wrapper = self.obj('wrapper', '.text\n.globl exported\nexported: jmp value@PLT\n')
        library = self.root / os.fsdecode(b'library\xff.so')
        for value in [11, 22]:
            self.checked(['ld.lld', '-shared', '-z', 'noexecstack', self.objects[value], '-o', library])
            self.source.write_bytes(b'INPUT(wrapper.o "' + os.fsencode(library) + b'")\n')
            for flavor in ['bald', 'ld.lld']:
                flags = ['--shared', '--section-start=.text=0x1000', '-z', 'noexecstack', '-T', self.source]
                result, reference = self.link(flavor, [], flags, output='reference', reference=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                image, _ = self.compare(flavor, [], flags)
                for path in [image, reference]:
                    elf = Elf(path)
                    strings = elf.section_bytes(elf.sections['.dynstr'])
                    dynamic = elf.section_bytes(elf.sections['.dynamic'])
                    needed = []
                    for offset in range(0, len(dynamic), 16):
                        tag, index = struct.unpack_from('<QQ', dynamic, offset)
                        if tag == 1:
                            needed.append(strings[index:strings.index(0, index)])
                    self.assertEqual(needed, [os.fsencode(library)])
                    answer = self.checked([sys.executable, '-c',
                        'import ctypes,sys; print(ctypes.CDLL(sys.argv[1]).exported())', path])
                    self.assertEqual(answer.strip(), str(value).encode())

    def test_unchanged_utf8_scripts_keep_null_link_proofs(self):
        for flavor in ['bald', 'ld.lld']:
            for name in ['ascii.o', 'unicode\u00e9.o']:
                (self.root / name).write_bytes(self.objects[11].read_bytes())
                self.source.write_text('INPUT(entry.o "' + name + '")\n'
                    'SECTIONS { . = 0x400000; .text : { *(.text) } }\n')
                self.check_link(flavor, 11)
                result, _ = self.link(flavor, [], ['--section-start=.text=0x400000', '-T', self.source], warm=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b'null-link:', result.stderr)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
