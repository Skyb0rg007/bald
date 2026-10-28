#!/usr/bin/env python3
"""F949/F950: valid deep inputs and bounded cyclic/malformed handling."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit


class Deep(Audit):
    def test_f949_deep_implicit_scripts_and_cycles(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n')
        for i in range(1000):
            (self.root / ('libchain' + str(i) + '.a')).write_text(
                'INPUT(-lchain' + str(i + 1) + ')' if i != 999 else 'INPUT(entry.o)')
        for flavor in ['bald', 'ld.lld']:
            result, _ = self.link(flavor, ['-lchain0'], ['-L.'])
            self.assertEqual(result.returncode, 0, result.stderr)
            (self.root / 'libcycle.a').write_text('INPUT(-lcycle)')
            result, _ = self.link(flavor, ['-lcycle'], ['-L.'])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'cycle', result.stderr.lower())
            (self.root / 'libalias.a').symlink_to('libcycle.a')
            (self.root / 'libcycle.a').write_text('INPUT(-lalias)')
            result, _ = self.link(flavor, ['-lcycle'], ['-L.'])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'cycle', result.stderr.lower())
            (self.root / 'libalias.a').unlink()

    def test_f950_nested_cpp_version_script_matching(self):
        version = self.root / 'version'
        version.write_text('V1 { global: extern "C++" { B?A?A*; }; local: *; };')
        for depth in [127, 128, 250]:
            mangled = '_ZN1BI' + '1AI' * depth + 'i' + 'E' * depth + 'E1gEv'
            obj = self.obj('nested', '.text\n.globl ' + mangled + '\n.type ' + mangled + ',@function\n' + mangled + ': ret\n')
            for flavor in ['bald', 'ld.lld']:
                result, output = self.link(flavor, [obj], ['-shared', '--version-script=' + str(version)])
                self.assertEqual(result.returncode, 0, result.stderr)
                symbols = self.checked(['readelf', '--dyn-syms', '-W', output])
                self.assertIn(mangled.encode() + b'@@V1', symbols)


if __name__ == '__main__':
    Deep.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
