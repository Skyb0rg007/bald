#!/usr/bin/env -S uv run --managed-python --script
"""Z9 ELF incremental debug and dependency-report regressions."""
from pathlib import Path
import re
import struct
import unittest

from script_support import load_script

base = load_script('test-cataloged-options.py', 'z9_support')


class Z9(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    read = base.CatalogedOptions.read

    def dump(self, section):
        self.run_tool(['llvm-objcopy', '--dump-section', f'{section}=section.bin', 'out'])
        return (self.root / 'section.bin').read_bytes()

    def test_z9_1_icf_fold_changes_invalidate_debug_chunks(self):
        # The earlier input is the ICF leader, but sorting places the other
        # function first when they differ. Its address stays fixed across folds.
        self.obj('follower', '.section .text.a,"ax",@progbits\n'
                 '.globl follower\n.type follower,@function\nfollower: .Lfollower: ret\n'
                 '.section .debug_ranges,"",@progbits\n.quad .Lfollower,.Lfollower+1\n'
                 '.section .debug_line,"",@progbits\n.quad .Lfollower,.Lfollower+1\n')
        self.obj('external', '.section .debug_ranges,"",@progbits\n'
                 '.quad follower,follower+1\n')
        (self.root / 'sort.ld').write_text('SECTIONS { . = 0x400000; '
            '.text : { *(SORT_BY_NAME(.text.*)) } '
            '.debug_ranges 0 : { *(.debug_ranges) } }')
        self.env['BALD_CACHE'] = str(self.root / 'icf-cache')
        args = [self.root / 'ld.lld', '--incremental', '--icf=all', '--stats',
                '-e', 'leader', '-T', 'sort.ld', 'leader.o', 'follower.o', 'external.o']
        for instruction in ['nop', 'ret', 'nop', 'ret']:
            self.obj('leader', '.section .text.z,"ax",@progbits\n'
                     f'.globl leader\n.type leader,@function\nleader: {instruction}\n')
            self.run_tool([*args, '-o', 'out'])
            expected = (0x400000, 0x400001) if instruction == 'nop' else (1, 1)
            self.assertEqual(struct.unpack('<4Q', self.dump('.debug_ranges')), expected * 2)
            self.assertEqual(struct.unpack('<2Q', self.dump('.debug_line')),
                             (0x400000, 0x400001))
            warm = (self.dump('.debug_ranges'), self.dump('.debug_line'))
            self.env['BALD_CACHE'] = '0'
            self.run_tool([*args, '-o', 'fresh'])
            self.run_tool(['llvm-objcopy', '--dump-section',
                           '.debug_ranges=fresh-ranges', '--dump-section',
                           '.debug_line=fresh-line', 'fresh'])
            self.assertEqual(warm, ((self.root / 'fresh-ranges').read_bytes(),
                                    (self.root / 'fresh-line').read_bytes()))
            self.env['BALD_CACHE'] = str(self.root / 'icf-cache')

    def test_z9_2_absent_debug_indexes_shrink_reused_outputs(self):
        self.obj('large', '.data\n.space 262144\n')
        for cache in ['0', str(self.root / 'cache')]:
            self.env['BALD_CACHE'] = cache
            for flags in [['--gdb-index', '--debug-names'], ['--gdb-index'],
                          ['--debug-names']]:
                with self.subTest(cache=cache, flags=flags):
                    self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', 'large.o'])
                    large_size = (self.root / 'out').stat().st_size
                    args = [self.root / 'bald', *flags, 'entry.o']
                    self.run_tool([*args, '-o', 'out'])
                    reused = (self.root / 'out').read_bytes()
                    self.run_tool([*args, '-o', 'fresh'])
                    fresh = (self.root / 'fresh').read_bytes()
                    self.assertLess(len(fresh), large_size)
                    self.assertEqual(len(reused), len(fresh), 'old output tail survived')
                    self.assertEqual(reused, fresh)
                    self.run_tool([*args, '-o', 'out'])
                    self.assertEqual((self.root / 'out').read_bytes(), fresh)


if __name__ == '__main__':
    unittest.main()
