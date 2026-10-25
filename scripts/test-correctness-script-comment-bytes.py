#!/usr/bin/env python3
"""F287/F289 bounded comment-byte acceptance and retained script edits."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from script_support import require_linux_x86_64


class Comments(Audit):
    def test_comment_bytes(self):
        require_linux_x86_64(self)
        entry = self.obj('entry', '.text\n.globl _start\n_start: mov $11,%edi; mov $60,%eax; syscall\n')
        source = self.root / 'input.ld'
        child = self.root / 'child.ld'
        version = self.root / 'version.map'
        dynamic = self.root / 'dynamic.list'
        for flavor in ['bald', 'ld.lld']:
            for included in [False, True]:
                for padding in [b'/*\xff*/', b'#\xc3\n', b'/*\xfe*/', b'/*UTF-8 \xc3\xa9*/']:
                    contents = padding + b'\nINPUT(' + str(entry).encode() + b')\n'
                    if included:
                        source.write_bytes(b'INCLUDE child.ld\n')
                        child.write_bytes(contents)
                    else:
                        source.write_bytes(contents)
                    version.write_bytes(padding + b'\nV { global: _start; local: *; };\n')
                    dynamic.write_bytes(padding + b'\n{ _start; };\n')
                    flags = ['--section-start=.text=0x400000', '-T', source, '--version-script', version, '--dynamic-list', dynamic]
                    reference, ref = self.link(flavor, [], flags, output='reference', reference=True)
                    self.assertEqual(reference.returncode, 0, reference.stderr)
                    image, _ = self.compare(flavor, [], flags)
                    self.assertEqual(self.tool([image]).returncode, 11)
                    self.assertEqual(self.tool([ref]).returncode, 11)
                    left, right = Elf(image), Elf(ref)
                    left_code = left.bytes_at(left.symbols()['_start'][0], 12)
                    right_code = right.bytes_at(right.symbols()['_start'][0], 12)
                    self.assertEqual(left_code, bytes.fromhex('bf0b000000b83c0000000f05'))
                    self.assertEqual(left_code, right_code)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
