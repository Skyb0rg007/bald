#!/usr/bin/env -S uv run --managed-python --script
"""F108: later LLVM modules participate in direct, archive and partial routes."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
REF = reference_lld('ld.lld')


@unittest.skipUnless(sys.platform == 'linux' and os.uname().machine == 'x86_64',
                     'native x86-64 ELF execution required')
class MultipleModules(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-multi-module-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')
        for name, text in [('first', 'extern int second(void); int first(void){return second()+1;}'),
                           ('second', '__attribute__((noinline,used)) int second(void){return 41;}'),
                           ('unused', 'int third(void){return 13;}')]:
            (self.root / (name + '.c')).write_text(text)
            self.tool(['clang', '-flto', '-O1', '-c', name + '.c', '-o', name + '.bc'])
        (self.root / 'start.s').write_text('.text\n.globl _start\n_start: call first\n'
            'mov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        self.tool(['as', 'start.s', '-o', 'start.o'])

    def tool(self, command, ok=True):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode == 0, ok, f'{command}: {result.stderr}')
        self.assertNotIn('panicked', result.stderr)
        return result

    def link(self, linker, inputs, flags=(), output='out'):
        own = ['--no-fork', '--threads=1', '-m', 'elf_x86_64'] if linker == BINARY else []
        self.tool([linker, *own, *flags, *inputs, '-o', output])
        return self.root / output

    def test_later_definitions_are_not_hidden_by_the_first_summary(self):
        for count in [2, 3]:
            self.tool(['llvm-cat', '-b', 'first.bc', 'second.bc', *(['unused.bc'] if count == 3 else []),
                       '-o', 'all.bc'])
            self.tool(['llvm-ar', 'rcs', 'all.a', 'all.bc'])
            names = self.tool(['llvm-nm', 'all.bc']).stdout
            self.assertIn('first', names)
            self.assertIn('second', names)
            for inputs in [['all.bc'], ['all.a']]:
                for partial in [None, BINARY, REF]:
                    with self.subTest(count=count, archive=inputs[0].endswith('.a'), partial=str(partial)):
                        selected = ['start.o', *inputs]
                        if partial is not None:
                            self.link(partial, selected, ['-r'], 'partial.o')
                            selected = ['partial.o']
                        for final in [BINARY, REF]:
                            out = self.link(final, selected, ['-static'])
                            result = subprocess.run([out], timeout=10)
                            self.assertEqual(result.returncode, 42)
                            table = self.tool(['llvm-nm', out]).stdout
                            self.assertIn('first', table)
                            self.assertIn('second', table)

    def test_duplicate_in_a_later_module_is_diagnosed(self):
        self.tool(['llvm-cat', '-b', 'first.bc', 'second.bc', 'second.bc', '-o', 'duplicate.bc'])
        result = self.tool([BINARY, '--no-fork', '-m', 'elf_x86_64', '-r',
                            'duplicate.bc', '-o', 'bad.o'], ok=False)
        self.assertTrue(any(word in result.stderr.lower() for word in ['duplicate', 'multiply defined']),
                        result.stderr)
        # Pinned LLD coalesces identical modules within one llvm-cat container.
        # Both frontends must still reject independent conflicting input files.
        self.tool([REF, '-r', 'duplicate.bc', '-o', 'reference-duplicate.o'])
        (self.root / 'conflict.c').write_text('int second(void){return 99;}')
        self.tool(['clang', '-flto', '-O1', '-c', 'conflict.c', '-o', 'conflict.bc'])
        for linker in [BINARY, REF]:
            own = ['--no-fork', '-m', 'elf_x86_64'] if linker == BINARY else []
            result = self.tool([linker, *own, '-r', 'second.bc', 'conflict.bc', '-o', 'bad.o'], ok=False)
            self.assertTrue(any(word in result.stderr.lower() for word in ['duplicate', 'multiply defined']),
                            result.stderr)


if __name__ == '__main__':
    unittest.main()
