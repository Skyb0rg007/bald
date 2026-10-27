#!/usr/bin/env python3
"""F339: ordered script searches and retained negative probes through INPUT/GROUP."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class SearchDirectories(Audit):
    def test_earlier_directories_invalidate_retained_later_providers_when_a_file_appears(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call selected; mov %eax,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,"",@progbits\n')
        early, late = self.root/'early', self.root/'late'
        early.mkdir()
        late.mkdir()
        first, second = self.root/'first.ld', self.root/'second.ld'
        first.write_text(f'SEARCH_DIR("{early}")\n')
        for flavor in ['bald', 'ld.lld']:
            for command in ['INPUT', 'GROUP']:
                for library in [False, True]:
                    with self.subTest(flavor=flavor, command=command, library=library):
                        filename = 'libchosen.a' if library else 'chosen.o'
                        entry = '-lchosen' if library else 'chosen.o'
                        (early/filename).unlink(missing_ok=True)
                        source = self.obj('selected', '.text\n.globl selected\nselected: mov $7,%eax; ret\n.section .note.GNU-stack,"",@progbits\n')
                        if library:
                            self.checked(['llvm-ar', 'crs', late/filename, source])
                        else:
                            (late/filename).write_bytes(source.read_bytes())
                        second.write_text(f'SEARCH_DIR("{late}") {command}({entry})\n')
                        inputs = [main, first, second]
                        for _ in range(2):
                            image, _ = self.compare(flavor, inputs)
                            self.assertEqual(self.tool([image]).returncode, 7)
                        source = self.obj('selected', '.text\n.globl selected\nselected: mov $13,%eax; ret\n.section .note.GNU-stack,"",@progbits\n')
                        if library:
                            self.checked(['llvm-ar', 'crs', early/filename, source])
                        else:
                            (early/filename).write_bytes(source.read_bytes())
                        # Neither script nor any former input changed: the
                        # newly appearing earlier candidate alone invalidates reuse.
                        image, log = self.compare(flavor, inputs)
                        self.assertNotIn('null-link', log)
                        self.assertEqual(self.tool([image]).returncode, 13)
                        result, reference = self.link(flavor, inputs, output='reference', reference=True)
                        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                        self.assertEqual(self.tool([reference]).returncode, 13)


if __name__ == '__main__':
    unittest.main()
