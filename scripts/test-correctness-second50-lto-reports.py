#!/usr/bin/env python3
"""F1104: preserve original IR extraction identities across code generation."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Reports(Audit):
    def compile(self, name, text, lto=True):
        source = self.root / (name + '.c')
        source.write_text(text)
        output = source.with_suffix('.o')
        self.checked(['clang', '-O2', '-c', *(['-flto'] if lto else []), source, '-o', output])
        return output

    def test_f1104_ir_archives_report_original_pull_chain(self):
        a = self.compile('a', 'int lib1(void); int main(void){return lib1()!=11;}')
        first = self.compile('l1', 'int lib2(void); int lib1(void){return lib2()+1;}')
        second = self.compile('l2', 'int lib2(void){return 10;}')
        archive = self.root / 'liba.a'
        self.checked(['llvm-ar', 'rcs', archive, first, second])
        why, stats = self.root / 'why.txt', self.root / 'stats.txt'
        for flavor in ['ld.lld', 'bald']:
            output = self.root / 'program'
            mapfile = self.root / 'program.map'
            flags = [f'--why-extract={why}', f'--print-archive-stats={stats}', '-t'] if flavor == 'ld.lld' else ['-Map', mapfile, '-t']
            result = self.tool(['clang', '-fuse-ld=' + str(self.root / flavor), a, archive, '-Wl,' + ','.join(map(str, flags)), '-o', output])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(self.tool([output]).returncode, 0)
            trace = result.stdout.decode()
            self.assertIn(str(a), trace)
            self.assertIn(str(archive), trace)
            self.assertNotIn('/tmp/lto-', trace)
            if flavor == 'ld.lld':
                text = why.read_text()
                self.assertIn(str(a) + '\t' + str(archive) + '(l1.o)\tlib1', text)
                self.assertIn(str(archive) + '(l1.o)\t' + str(archive) + '(l2.o)\tlib2', text)
                rows = [row.split() for row in stats.read_text().splitlines()]
                self.assertIn(['2', '2', str(archive)], rows)
            else:
                text = mapfile.read_text()
                self.assertIn(str(archive) + '(l1.o)', text)
                self.assertIn(str(archive) + '(l2.o)', text)
                self.assertIn('(lib1)', text)
                self.assertIn('(lib2)', text)

    def test_f1104_gcc_gimple_map_and_trace(self):
        (self.root / 'ld').symlink_to(self.binary)
        sources = {
            'a': 'int lib1(void); int main(void){return lib1()!=11;}',
            'l1': 'int lib2(void); int lib1(void){return lib2()+1;}',
            'l2': 'int lib2(void){return 10;}',
        }
        for name, text in sources.items():
            source = self.root / (name + '.c')
            source.write_text(text)
            self.checked(['gcc', '-O2', '-flto', '-c', source, '-o', source.with_suffix('.o')])
        archive = self.root / 'liba.a'
        self.checked(['gcc-ar', 'rcs', archive, self.root / 'l1.o', self.root / 'l2.o'])
        mapfile, output = self.root / 'gcc.map', self.root / 'gcc.out'
        result = self.tool(['gcc', '-B' + str(self.root) + '/', self.root / 'a.o', archive, '-Wl,-t,-Map,' + str(mapfile), '-o', output])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(self.tool([output]).returncode, 0)
        for member, symbol in [('l1.o', 'lib1'), ('l2.o', 'lib2')]:
            self.assertIn(str(archive) + '(' + member + ')', mapfile.read_text())
            self.assertIn('(' + symbol + ')', mapfile.read_text())
        self.assertIn(str(self.root / 'a.o'), result.stdout.decode())
        self.assertIn(str(archive), result.stdout.decode())
        self.assertNotIn('/tmp/cc', result.stdout.decode())

    def test_f1104_backward_ir_reference(self):
        a = self.compile('native', 'int lib1(void); int main(void){return lib1()!=11;}', False)
        first = self.compile('l1', 'int lib1(void){return 11;}')
        archive = self.root / 'liba.a'
        self.checked(['llvm-ar', 'rcs', archive, first])
        result = self.tool(['clang', '-fuse-ld=' + str(self.root / 'ld.lld'), archive, a, '-Wl,--warn-backrefs', '-o', self.root / 'out'])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        warning = result.stderr.decode()
        self.assertIn('backward reference detected: lib1', warning)
        self.assertIn(str(a), warning)
        self.assertIn(str(archive) + '(l1.o)', warning)


if __name__ == '__main__': unittest.main()
