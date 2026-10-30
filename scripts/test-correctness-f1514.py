#!/usr/bin/env python3
"""F1514: GNU INSERT groups follow the eager/lazy RELRO boundary."""
from pathlib import Path
import signal
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Relro(Audit):
    def test_insert_permissions_and_native_writes(self):
        source = self.root / 'main.c'
        source.write_text('__attribute__((section(".mylist"),used)) volatile int items[4]={1,2,3,4};\n'
                          'int main(int argc,char **argv){if(argc>1)items[1]=9;return items[1]==2?42:43;}\n')
        (self.root / 'ld').symlink_to(self.binary)
        # BEFORE .data belongs to RELRO only with eager binding. AFTER .data
        # stays writable; AFTER .got is still before the eager boundary.
        for anchor, eager, relro, protected in [
            ('BEFORE .data', True, True, True),
            ('AFTER .data', True, True, False),
            ('AFTER .got', True, True, True),
            ('BEFORE .data', False, True, False),
            ('BEFORE .data', True, False, False),
            ('AFTER .anchor', True, True, True),
        ]:
            script = self.root / 'insert.ld'
            prefix = ('SECTIONS { .anchor : { BYTE(0) } } INSERT BEFORE .data; '
                      if anchor == 'AFTER .anchor' else '')
            script.write_text(prefix + 'SECTIONS { .mylist : { KEEP(*(.mylist)) } } INSERT ' + anchor + ';')
            for reference in [True, False]:
                with self.subTest(anchor=anchor, eager=eager, relro=relro, reference=reference):
                    image = self.root / 'app'
                    command = ['gcc', '-O1', '-fPIE', '-pie', source, '-o', image,
                               '-Wl,-T,' + str(script), '-Wl,-z,' + ('now' if eager else 'lazy'),
                               '-Wl,-z,' + ('relro' if relro else 'norelro')]
                    if not reference:
                        command += ['-B' + str(self.root), '-Wl,--no-fork,--threads=1']
                    self.checked(command)
                    parsed = Elf(image)
                    section = parsed.sections['.mylist']
                    self.assertEqual(parsed.section_bytes(section), b'\x01\0\0\0\x02\0\0\0\x03\0\0\0\x04\0\0\0')
                    ranges = [(p[3], p[3] + p[6]) for p in parsed.segments if p[0] == 0x6474e552]
                    inside = any(start <= section[3] and section[3] + section[5] <= end for start, end in ranges)
                    self.assertEqual(inside, protected, ranges)
                    data = parsed.sections['.data']
                    self.assertFalse(any(start <= data[3] < end for start, end in ranges))
                    self.assertEqual(self.tool([image]).returncode, 42)
                    self.assertEqual(self.tool([image, 'write']).returncode,
                                     -signal.SIGSEGV if protected else 43)

    def test_retained_boundary_changes_match_fresh_links(self):
        obj = self.obj('entry', '.text\n.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n'
                       '.data\n.quad 9\n.section .extra,"aw"\n.quad 17\n')
        script = self.root / 'insert.ld'
        for side in ['BEFORE', 'AFTER', 'BEFORE']:
            script.write_text('SECTIONS { .extra : { *(.extra) } } INSERT ' + side + ' .data;')
            image, _ = self.compare('bald', [obj], ['-pie', '--no-dynamic-linker', '-z', 'now',
                                                  '-z', 'relro', '-T', script])
            parsed = Elf(image)
            section = parsed.sections['.extra']
            protected = any(p[0] == 0x6474e552 and p[3] <= section[3]
                            and section[3] + section[5] <= p[3] + p[6] for p in parsed.segments)
            self.assertEqual(protected, side == 'BEFORE')
            self.assertEqual(self.tool([image]).returncode, 42)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
