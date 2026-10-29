#!/usr/bin/env python3
"""Frontend-specific diagnostic and dependency names, checked against linkers."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()
NAMES = [('_ZTVN4llvm4PassE', 'vtable for llvm::Pass'),
         ('_ZTTN4llvm4PassE', 'VTT for llvm::Pass'),
         ('_ZN4llvm15AnalysisManagerINS_6ModuleEJEE3fooEv',
          'llvm::AnalysisManager<llvm::Module>::foo()')]


class Names(Audit):
    def test_f1066_undefined_and_duplicate_names_follow_demangle_policy(self):
        for number, (name, readable) in enumerate(NAMES):
            user = self.obj('user' + str(number), '.globl _start\n.text\n_start: .quad ' + name)
            provider = self.obj('provider' + str(number), '.globl ' + name + '\n.data\n' + name + ': .quad 0')
            duplicate = self.obj('duplicate' + str(number), '.globl ' + name + '\n.data\n' + name + ': .quad 1')
            for flavor in ['bald', 'ld.lld']:
                for demangle in [True, False]:
                    flags = ['--demangle' if demangle else '--no-demangle']
                    expected = readable if demangle else name
                    for reference in [True, False]:
                        for objects in [[user], [user, provider, duplicate]]:
                            result, _ = self.link(flavor, objects, flags, reference=reference)
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn(expected.encode(), result.stderr)
                            if demangle:
                                self.assertNotIn(b'{vtable(', result.stderr)
                                self.assertNotIn(b'Module, >', result.stderr)

    def test_f1066_mold_dependency_rows_use_the_same_gnu_names(self):
        for number, (name, readable) in enumerate(NAMES):
            user = self.obj('user' + str(number), '.globl _start\n.text\n_start: .quad ' + name)
            provider = self.obj('provider' + str(number), '.globl ' + name + '\n.data\n' + name + ': .quad 0')
            for demangle in [True, False]:
                result, _ = self.link('bald', [user, provider],
                    ['--print-dependencies', '--demangle' if demangle else '--no-demangle'])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(('\t' + (readable if demangle else name) + '\n').encode(), result.stdout)

    def test_f1066_ir_duplicates_use_the_frontend_demangler(self):
        name, readable = NAMES[0]
        objects = []
        for i in [1, 2]:
            source = self.root / ('ir' + str(i) + '.c')
            source.write_text('int value __asm__("' + name + '")=' + str(i) + ';')
            output = source.with_suffix('.o')
            self.checked(['clang', '-flto', '-c', source, '-o', output])
            objects.append(output)
        for flavor in ['bald', 'ld.lld']:
            for demangle in [True, False]:
                flags = ['-m', 'elf_x86_64', '-shared', '--demangle' if demangle else '--no-demangle']
                # Pinned LLD consumes real LLVM bitcode without a BFD plugin.
                reference, _ = self.link('ld.lld', objects, flags, reference=True)
                own, _ = self.link(flavor, objects, flags)
                for result in [reference, own]:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn((readable if demangle else name).encode(), result.stderr)


if __name__ == '__main__':
    unittest.main()
