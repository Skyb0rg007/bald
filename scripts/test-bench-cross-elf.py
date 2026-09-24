#!/usr/bin/env python3
"""Guard the cross-target corpus generator and link harness without toolchains."""
import importlib.util
from pathlib import Path
import unittest


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = load('cross_corpus', 'generate-cross-elf-corpus.py')
BENCH = load('cross_bench', 'bench-cross-elf.py')


class GeneratorTests(unittest.TestCase):
    def test_sources_are_deterministic_and_cover_the_features(self):
        first = GEN.tu_source(3, 50, 40, ifunc=True, pad=4096)
        self.assertEqual(first, GEN.tu_source(3, 50, 40, ifunc=True, pad=4096))
        for feature in ('aligned(64)', 'tls_model("local-dynamic")', 'tls_model("initial-exec")',
                        '__attribute__((common))', '__attribute__((weak))', 'ifunc("resolve_3")',
                        '.space 4096', 'int (*const tab_3'):
            self.assertIn(feature, first)
        plain = GEN.tu_source(3, 50, 40, ifunc=False, pad=0)
        self.assertNotIn('ifunc', plain)
        self.assertNotIn('.space', plain)

    def test_every_called_function_is_defined(self):
        tus, funcs = 7, 20
        sources = [GEN.tu_source(i, tus, funcs, ifunc=False, pad=0) for i in range(tus)]
        defined = {f'f_{i}_{j}' for i in range(tus) for j in range(funcs)}
        for source in sources:
            for line in source.splitlines():
                if line.startswith('int f_') and line.endswith('(int);'):
                    self.assertIn(line[4:-6], defined)

    def test_freestanding_main_carries_an_entry_and_tls_stubs(self):
        hosted = GEN.main_source(10, 1, True)
        self.assertIn('printf', hosted)
        self.assertNotIn('_start', hosted)
        free = GEN.main_source(10, 0, False)
        self.assertIn('void _start(void)', free)
        self.assertIn('__tls_get_addr', free)

    def test_driver_arguments_drop_the_plugin_and_output(self):
        text = ('gcc version 13\n'
                ' "/usr/libexec/gcc/cc1" "-quiet" "x.c"\n'
                ' /usr/libexec/gcc/x86_64-linux-gnu/13/collect2 -plugin /p/liblto.so '
                '-plugin-opt=/p/lto-wrapper --sysroot=/ --build-id -m elf_x86_64 -pie '
                '-o OUT /lib/Scrt1.o a.o -lc\n')
        self.assertEqual(GEN.driver_link_arguments(text),
                         ['--build-id', '-m', 'elf_x86_64', '-pie', '/lib/Scrt1.o', 'a.o', '-lc'])
        clang = ' "/usr/bin/ld" "-pie" "-m" "elf64lriscv" "-o" "OUT" "a.o"\n'
        self.assertEqual(GEN.driver_link_arguments(clang), ['-pie', '-m', 'elf64lriscv', 'a.o'])

    def test_targets_name_their_emulations(self):
        for name, config in GEN.TARGETS.items():
            self.assertTrue(config['emulation'], name)
            if config.get('qemu'):
                self.assertTrue(config.get('hosted') and config.get('sysroot'), name)


class HarnessTests(unittest.TestCase):
    def test_rounds_rotate_the_linker_order(self):
        items = ['a', 'b', 'c']
        self.assertEqual([BENCH.rotated(items, r)[0] for r in range(4)], ['a', 'b', 'c', 'a'])

    def test_a_crash_is_never_a_plausible_run(self):
        self.assertTrue(BENCH.plausible((0, '123\n')))
        self.assertTrue(BENCH.plausible((1, '124\n')))
        self.assertFalse(BENCH.plausible((-11, '')))
        self.assertFalse(BENCH.plausible((0, '')))
        self.assertFalse(BENCH.plausible(('link failed: x',)))

    def test_linker_arguments_split_like_a_shell(self):
        self.assertEqual(BENCH.parse_linker("bald=target/release/bald --no-fork"),
                         ('bald', ['target/release/bald', '--no-fork']))
        with self.assertRaises(Exception):
            BENCH.parse_linker('bald')


if __name__ == '__main__':
    unittest.main()
