#!/usr/bin/env python3
"""Archive default definitions and GNU/LLD versioned export policies."""
import unittest
from script_support import load_script
base = load_script('test-cataloged-options.py', 'version_exports_support')

class Versions(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj

    def exports(self):
        text = self.run_tool(['readelf', '--dyn-syms', '-W', 'out']).stdout
        return {f[-1] for line in text.splitlines() if len(f := line.split()) == 8
                and f[4] != 'LOCAL' and f[6] != 'UND'}

    def test_lists_and_scripts(self):
        obj = self.obj('versions', '.text\n.globl old,new\nold: ret\nnew: ret\n'
                       '.symver old,api@VE1\n.symver new,api@@VE2\n')
        for mode, reference in [('bald', base.GNU), ('ld.lld', base.LLD)]:
            for pattern in ['api', 'api*', 'api?*', '"api@VE1"', '"api@@VE2"', '*E2']:
                for dynamic in [False, True]:
                    (self.root / 'versions.map').write_text(
                        'VE1 {}; VE2 {};' if dynamic else
                        'VE1 { global: ' + pattern + '; }; VE2 { local: *; };')
                    args = (['--undefined-version'] if mode == 'ld.lld' else []) + ['-pie', '-E', '--version-script=versions.map', 'entry.o', obj, '-o', 'out']
                    if dynamic:
                        (self.root / 'list').write_text('{ ' + pattern + '; };')
                        args = ['-pie', '--dynamic-list=list', '--version-script=versions.map', 'entry.o', obj, '-o', 'out']
                    observations = []
                    for linker in [reference, self.root / mode]:
                        self.run_tool([linker, *args])
                        observations.append(self.exports())
                    with self.subTest(mode=mode, pattern=pattern, dynamic=dynamic):
                        self.assertEqual(*[{n for n in names if n.startswith("api")} for names in observations])

    def test_excluded_alias(self):
        obj = self.obj('archive', '.text\n.globl target\n.type target,@function\ntarget: ret\n')
        self.run_tool(['ar', 'rcs', 'liba.a', obj])
        for kind in [['-shared'], ['-pie', '-E', 'entry.o']]:
            observations = []
            for linker in [base.LLD, self.root / 'ld.lld']:
                self.run_tool([linker, *kind, '--exclude-libs=ALL', '--defsym=alias=target', '-u', 'target', 'liba.a', '-o', 'out'])
                observations.append(self.exports())
            self.assertEqual(*observations)
            self.assertIn('alias', observations[0])

    def test_archive_default_settles_plain(self):
        a = self.obj('a', '.text\n.globl trigger,impl\ntrigger: ret\nimpl: ret\n.symver impl,api@@V\n')
        b = self.obj('b', '.text\n.globl api\napi: ret\n')
        ref = self.obj('ref', '.data\n.quad api\n')
        self.run_tool(['ar', 'rcs', 'liba.a', a])
        self.run_tool(['ar', 'rcs', 'libb.a', b])
        for mode in ['bald', 'ld.lld']:
            self.run_tool([self.root / mode, 'entry.o', '-u', 'trigger', 'liba.a', ref,
                           'libb.a', '-o', 'out'])

    def test_exported_plain_winner(self):
        strong = self.obj('strong', '.text\n.globl api\napi: ret\n')
        weak = self.obj('weak', '.text\n.weak impl\nimpl: ret\n.symver impl,api@@V\n')
        ref = self.obj('dso', '.data\n.quad api\n')
        self.run_tool([base.LLD, '-shared', ref, '-o', 'libref.so'])
        for linker in [base.LLD, self.root / 'ld.lld']:
            self.run_tool([linker, 'entry.o', strong, weak, './libref.so', '-o', 'out'])
            self.assertTrue(any(n.split('@')[0] == 'api' for n in self.exports()))

if __name__ == '__main__':
    unittest.main()
