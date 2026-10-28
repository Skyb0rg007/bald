#!/usr/bin/env python3
"""F948: exact export-list scaling without changing Mach-O symbol visibility."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit


class Lists(Audit):
    def test_f948_exact_and_mixed_lists(self):
        count = 6000
        obj = self.obj('functions', '.text\n' + ''.join('.globl _f' + str(i) + '\n_f' + str(i) + ': ret\n' for i in range(count)) + '.subsections_via_symbols\n', 'x86_64-apple-macos13')
        symbols = self.root / 'symbols'
        symbols.write_text(''.join('_f' + str(i) + '\n' for i in range(count // 2)) + '_f59*\n')
        expected = {('_f' + str(i)).encode() for i in range(count) if i < count // 2 or str(i).startswith('59')}
        for option in ['-exported_symbols_list', '-unexported_symbols_list']:
            if option == '-unexported_symbols_list':
                kept = {('_f' + str(i)).encode() for i in range(count)} - expected
            else:
                kept = expected
            for reference in [True, False]:
                result, output = self.link('ld64.lld', [obj], ['-arch', 'x86_64', '-dylib', '-platform_version', 'macos', '13', '13', option, symbols], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                names = self.checked(['llvm-nm', '--extern-only', '--defined-only', '--just-symbol-name', output])
                self.assertEqual({name for name in names.splitlines() if name.startswith(b'_f')}, kept)


if __name__ == '__main__':
    Lists.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
