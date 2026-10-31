#!/usr/bin/env python3
"""LLD wrap binding is captured before redirection and transferred after resolution."""
import os
import platform
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BALD = Path(sys.argv.pop(1)).resolve()

@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64', 'requires x86-64 Linux and GCC')
class Binding(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-wrap-binding-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name, binary in [('bald', BALD), ('reference', reference_lld('ld.lld'))]:
            directory = self.root / name
            directory.mkdir()
            (directory / 'ld.lld').symlink_to(binary)

    def run_tool(self, *args):
        result = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True,
                                env=dict(os.environ, BALD_CACHE='0', LD_LIBRARY_PATH=str(self.root)), timeout=90)
        self.assertEqual(result.returncode, 0, str(args) + "\n" + result.stderr.decode(errors='replace'))
        return result.stdout

    def obj(self, name, source, *flags):
        (self.root / (name + '.c')).write_text(source)
        self.run_tool('gcc', '-c', '-O1', '-fPIC', *flags, name + '.c', '-o', name + '.o')
        return name + '.o'

    def archive(self, *objects):
        self.run_tool('ar', 'rcs', 'liba.a', *objects)
        return 'liba.a'

    def dso(self, name, source):
        obj = self.obj(name, source)
        self.run_tool('gcc', '-shared', obj, '-o', name + '.so')
        return './' + name + '.so'

    def link(self, mode, objects, *flags):
        output = mode + '.out'
        self.run_tool('gcc', '-B' + str(self.root / mode) + '/', '-fuse-ld=lld', *objects, *flags, '-o', output)
        return output

    def compare(self, objects, *flags):
        for mode in ['reference', 'bald']:
            output = self.link(mode, objects, *flags)
            self.run_tool('./' + output)

    def test_F1833_weak_original_does_not_fetch_real_provider(self):
        obj = self.obj('w', '__attribute__((weak)) int x(void); int __real_x(void); int __wrap_x(void){return __real_x();} int use(void){return x ? x() : -1;}')
        archive = self.archive(self.obj('a', 'int marker=1; int x(void){return 3;}'))
        for mode in ['reference', 'bald']:
            output = self.link(mode, [obj, archive], '-shared', '-Wl,--wrap=x')
            self.assertNotIn(b' marker', self.run_tool('nm', output))

    def test_F1885_later_definition_prevents_script_extraction(self):
        main = self.obj('m', 'int __wrap_x(void){return 9;} int main(void){return 0;}')
        archive = self.archive(self.obj('a', 'int x(void){return 3;}'))
        strong = self.obj('s', 'int x(void){return 4;}')
        self.compare([main, archive, strong], '-Wl,--wrap=x,--defsym=alias=x')
        (self.root / 'alias.ld').write_text('alias = x;')
        self.compare([main, archive, strong, 'alias.ld'], '-Wl,--wrap=x')

    def test_F1951_strong_definition_wins_before_weak_binding_transfer(self):
        main = self.obj('m', '__attribute__((weak)) int x(void){return 3;} __attribute__((weak)) int __real_x(void); int __wrap_x(void){return 9;} int main(void){return __real_x()!=4;}')
        strong = self.obj('s', 'int x(void){return 4;}')
        self.compare([main, strong], '-Wl,--wrap=x')
        for storage in ['', '__thread ']:
            main = self.obj('m', f'__attribute__((weak)) {storage}int x=3; __attribute__((weak)) extern {storage}int __real_x; {storage}int __wrap_x=9; int main(void){{return __real_x!=4;}}')
            strong = self.obj('s', f'{storage}int x=4;')
            self.compare([main, strong], '-Wl,--wrap=x')

    def test_F1835_F1952_real_dso_demand_and_direct_binding(self):
        library = self.dso('libu', 'int d=7; int f(void){return 9;}')
        for pic in ['-fno-pic', '-fPIE']:
            main = self.obj('m', 'extern int d, __real_d; int f(void), __real_f(void); int __wrap_d=100; int __wrap_f(void){return 1000+__real_f();} int main(void){int(*p)(void)=__real_f; return d!=100 || f()!=1009 || __real_d!=7 || p()!=9;}', pic)
            for needed in ['--as-needed', '--no-as-needed']:
                self.compare([main, '-Wl,' + needed, library], '-no-pie' if pic == '-fno-pic' else '-pie', '-Wl,--wrap=d,--wrap=f')

    def test_F1994_forced_original_takes_weak_real_binding(self):
        main = self.obj('m', '__attribute__((weak)) int x(void); __attribute__((weak)) int __real_x(void); int __wrap_x(void){return __real_x ? __real_x() : 9;} int main(void){return x()!=9;}')
        self.compare([main], '-Wl,--wrap=x,-u,x')

    def test_F1995_strong_wrapper_demand_survives_weak_real_probe(self):
        main = self.obj('m', 'int x(void); __attribute__((weak)) int __real_x(void); int probe(void){return __real_x!=0;} int main(void){return x()!=9;}')
        library = self.dso('libw', 'int __wrap_x(void){return 9;}')
        self.compare([main, '-Wl,--as-needed', library], '-Wl,--wrap=x')

    def test_F1995_weak_original_satisfies_shared_undefined_check(self):
        main = self.obj('m', '__attribute__((weak)) int x(void); int main(void){return x ? 1 : 0;}')
        library = self.dso('libu', 'int x(void); int use(void){return x();}')
        self.compare([main, '-Wl,--no-as-needed', library], '-Wl,--wrap=x')

    def test_F1997_active_provide_extracts_original(self):
        main = self.obj('m', 'extern int alias; __attribute__((weak)) int marker; int __wrap_x=9; int main(void){return alias!=9 || marker!=1;}')
        archive = self.archive(self.obj('a', 'int x=7; int marker=1; int get(void){return x;}'))
        (self.root / 'alias.ld').write_text('PROVIDE(alias = x);')
        self.compare([main, archive, 'alias.ld'], '-Wl,--wrap=x')
        (self.root / 'unused.ld').write_text('PROVIDE(unused = x);')
        main = self.obj('m', '__attribute__((weak)) extern int marker; int main(void){return &marker!=0;}')
        self.compare([main, archive, 'unused.ld'], '-Wl,--wrap=x')

    def test_F2001_weak_regular_reference_overrides_dso_binding(self):
        main = self.obj('m', '__attribute__((weak)) int x(void); int main(void){return x ? 1 : 0;}')
        archive = self.archive(self.obj('a', 'int __real_x(void); int __wrap_x(void){return __real_x()+1000;}'))
        library = self.dso('libu', 'int x(void){return 9;}')
        for needed in ['--as-needed', '--no-as-needed']:
            for inputs in [[archive, library], [library, archive]]:
                self.compare([main, '-Wl,' + needed, *inputs], '-Wl,--wrap=x')

if __name__ == '__main__':
    unittest.main()
