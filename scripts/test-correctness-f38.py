#!/usr/bin/env python3
"""F38 region identity across includes, explicit/implicit selection and LMAs."""
import subprocess
import unittest

from script_support import load_script

base = load_script('test-z3-scripts.py', 'f38_z3')


class RegionIdentity(base.Scripts):
    def test_f38_alias_and_direct_names_share_vma_and_lma_cursors(self):
        self.obj('payload', '.section .first,"aw"\n.quad 1\n'
                 '.section .second,"aw"\n.quad 2\n')
        for count in [1, 9, 128]:
            aliases = ''.join(f'REGION_ALIAS("a{i}", ' +
                              ('ram' if i == 0 else f'a{i-1}') + ')\n'
                              for i in range(count))
            (self.root / 'aliases.ld').write_text(aliases)
            for origin in [0x500000, 0x600000]:
                for implicit in [False, True]:
                    script = ('MEMORY { rom (rx!w) : ORIGIN = 0x400000, LENGTH = 64K '
                              'ram (rw) : ORIGIN = 0x500000, LENGTH = 64K } '
                              'INCLUDE aliases.ld '
                              f'MEMORY {{ a{count-1} (rw) : ORIGIN = {origin}, LENGTH = 64K }} '
                              'SECTIONS { .text : { *(.text) } > rom '
                              '.first : { *(.first) } ' + ('' if implicit else f'> a{count-1} ') +
                              'AT> rom .second : { *(.second) } > ram AT> rom '
                              'first_lma = LOADADDR(.first); second_lma = LOADADDR(.second); '
                              f'alias_origin = ORIGIN(a{count-1}); origin = ORIGIN(ram); }}')
                    for reference in [True, False]:
                        with self.subTest(count=count, origin=origin, implicit=implicit,
                                          reference=reference):
                            self.link(script, reference=reference, objects=('start.o', 'payload.o'))
                            first, second = self.section('.first'), self.section('.second')
                            # With AT> alone, GNU chooses the load region's
                            # current address as the first section's VMA.
                            text = self.section('.text')
                            expected = (text[3] + text[5], origin) if implicit else (origin, origin + 8)
                            self.assertEqual((first[3], second[3]), expected)
                            syms = self.symbols()
                            self.assertEqual(syms['origin'][0], origin)
                            self.assertEqual(syms['alias_origin'][0], origin)
                            self.assertEqual(syms['second_lma'][0], syms['first_lma'][0] + 8)
                            self.assertEqual(subprocess.run([self.root / 'image'], timeout=10).returncode, 23)


if __name__ == '__main__':
    unittest.main()
