#!/usr/bin/env python3
"""LLD LTO ordering, output names, and temporary-stage regressions."""
from pathlib import Path
import os
import sys
import unittest
from correctness_completion_support import Audit

PLUGIN = os.environ.get('BALD_TEST_LLVM_GOLD', '/usr/lib/llvm-18/lib/LLVMgold.so')
CLANG = os.environ.get('BALD_TEST_CLANG', 'clang-18')


class Lto(Audit):
    def source(self, name, text, flags=()):
        source = self.root / (name + '.c')
        source.write_text(text)
        obj = source.with_suffix('.o')
        self.checked([CLANG, '-O1', '-fno-stack-protector', '-fno-pic', '-c', *flags, source, '-o', obj])
        return obj

    def test_f519_assembly_names_preserve_output_and_follow_module_directories(self):
        (self.root / 'nested').mkdir()
        for mode in ['full', 'thin', 'mixed']:
            for partitions in [1, 2]:
                objects = []
                for name, source in [('first', 'extern int b(void); void _start(void){b();}'),
                                     ('second', 'int b(void){return 7;}')]:
                    thin = mode == 'thin' or mode == 'mixed' and name == 'second'
                    objects.append(self.source(name, source, ['-flto=thin' if thin else '-flto']))
                expected = None
                for reference in [True, False]:
                    output = self.root / 'nested/emitted'
                    output.write_bytes(b'existing output must survive')
                    flags = ['--lto-emit-asm', f'--lto-partitions={partitions}']
                    if not reference:
                        flags += ['-plugin', PLUGIN]
                    result, _ = self.link('ld.lld', objects, flags, output='nested/emitted', reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output.read_bytes(), b'existing output must survive')
                    emitted = sorted(self.root.rglob('*.s'))
                    names = [str(path.relative_to(self.root)) for path in emitted]
                    if reference:
                        expected = names
                    self.assertEqual(names, expected, (mode, partitions, names))
                    self.assertTrue(names)
                    for path in emitted:
                        # LLVM 23's reference assembly uses .prefalign, which
                        # this LLVM 18 backend's assembler cannot read.
                        if not reference:
                            self.checked([CLANG, '-c', path, '-o', self.root / 'assembly.o'])
                        path.unlink()

    def test_f521_generated_constructors_follow_native_inputs_in_lld(self):
        start = self.source('start', 'volatile int value; extern void (*__init_array_start[])(void), (*__init_array_end[])(void); '
                            'void _start(void){for(void(**p)(void)=__init_array_start;p<__init_array_end;p++)(*p)(); '
                            '__asm__ volatile("syscall"::"a"(60L),"D"((long)value):"rcx","r11","memory");__builtin_unreachable();}')
        for thin in [False, True]:
            objects = []
            for letter, digit in [('A', 1), ('B', 2), ('C', 3)]:
                flags = ['-flto=thin' if thin else '-flto'] if letter == 'B' else []
                objects.append(self.source(letter, 'extern volatile int value; __attribute__((constructor)) '
                                           f'static void ctor{letter}(void){{value=value*10+{digit};}}', flags))
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    flags = ['-plugin', PLUGIN] if flavor == 'bald' or not reference else []
                    result, image = self.link(flavor, [objects[0], objects[1], objects[2], start], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.tool([image]).returncode, 132 if flavor == 'ld.lld' else 123)

    def test_f519_compile_and_publication_failures_preserve_previous_outputs(self):
        obj = self.source('failure', 'void _start(void){}', ['-flto=thin'])
        output = self.root / 'existing'
        assembly = self.root / 'existing.lto.failure.s'
        for invalid_target in [False, True]:
            output.write_bytes(b'old executable')
            if invalid_target:
                assembly.mkdir()
                flags = []
            else:
                assembly.write_bytes(b'old assembly')
                flags = ['-plugin-opt=mtriple=not-a-real-target']
            result, _ = self.link('ld.lld', [obj], ['-plugin', PLUGIN, '--lto-emit-asm', *flags], output='existing')
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_bytes(), b'old executable')
            if not invalid_target:
                self.assertEqual(assembly.read_bytes(), b'old assembly')
                assembly.unlink()

    def test_f519_default_fork_reports_publication_before_success(self):
        obj = self.source('fork', 'void _start(void){}', ['-flto=thin'])
        output = self.root / 'fork-output'
        assembly = self.root / 'fork-output.lto.fork.s'
        for invalid_target in [False, True]:
            output.write_bytes(b'old executable')
            if invalid_target:
                assembly.mkdir()
            result = self.tool([self.root / 'ld.lld', '--threads=1', '-plugin', PLUGIN,
                                '--lto-emit-asm', obj, '-o', output])
            self.assertEqual(result.returncode == 0, not invalid_target, result.stderr)
            self.assertEqual(output.read_bytes(), b'old executable')
            if not invalid_target:
                self.assertTrue(assembly.is_file())
                assembly.unlink()

    def test_f519_native_only_early_return_does_not_register_publication(self):
        obj = self.obj('native-only', '.globl _start\n_start: ret\n')
        for reference in [True, False]:
            (self.root / 'out').write_bytes(b'old executable')
            flags = ['--lto-emit-asm'] + ([] if reference else ['-plugin', PLUGIN])
            result, output = self.link('ld.lld', [obj], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_bytes(), b'old executable')
            self.assertFalse(list(self.root.glob('*.lto.*')))


if __name__ == '__main__':
    Lto.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
