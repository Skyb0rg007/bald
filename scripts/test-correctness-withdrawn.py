#!/usr/bin/env python3
"""Regressions for findings previously withdrawn from the correctness count."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit


class Withdrawn(Audit):
    def test_f908_ignored_options_obey_fatal_warnings(self):
        (self.root / 'libSystem.tbd').write_text(
            '--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n'
            'install-name: /usr/lib/libSystem.B.dylib\n...\n')
        for arch, target in [('x86_64', 'x86_64-apple-macos'), ('arm64', 'arm64-apple-macos')]:
            obj = self.obj('main', '.globl _main\n_main: ret\n', target)
            base = ['-arch', arch, '-platform_version', 'macos', '13', '13', '-e', '_main',
                    '-L.', '-lSystem']
            for option, warning in [
                (['-mark_dead_strippable_dylib'], b'only has effect with -dylib'),
                (['-why_live', '_main'], b'no effect without -dead_strip'),
            ]:
                for reference in [True, False]:
                    with self.subTest(arch=arch, option=option, reference=reference):
                        result, _ = self.link('ld64.lld', [obj], [*base, *option], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(warning, result.stderr)
                        result, _ = self.link('ld64.lld', [obj], [*base, *option, '-fatal_warnings'],
                                              reference=reference)
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                # Exercise repeated links and a fatal failure followed by recovery.
                self.compare('ld64.lld', [obj], [*base, *option])
                self.compare('ld64.lld', [obj], [*base, *option])
                self.compare('ld64.lld', [obj], [*base, *option, '-fatal_warnings'], success=False)
                self.compare('ld64.lld', [obj], [*base, *option])
            for flags in [
                ['-dylib', '-mark_dead_strippable_dylib'],
                ['-why_live', '_main', '-dead_strip'],
                [],
            ]:
                for reference in [True, False]:
                    result, _ = self.link('ld64.lld', [obj], [*base, *flags, '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    Withdrawn.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
