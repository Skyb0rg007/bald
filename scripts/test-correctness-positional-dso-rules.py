#!/usr/bin/env python3
"""Script demand, positional COMMON/visibility and indirect DSO regressions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols

Audit.binary = Path(sys.argv.pop(1)).resolve()

class Rules(Audit):
    def shared(self, name, source, deps=()):
        obj = self.obj(name, source)
        path = self.root / ('lib' + name + '.so')
        self.checked(['ld', '-shared', '-soname', path.name, obj, *deps, '-o', path])
        return path

    def linked(self, objects, flags=(), flavor='bald'):
        result, path = self.link(flavor, objects, flags)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return path

    def needed(self, path):
        return self.checked(['readelf', '-dW', path])

    def test_F1929_all_expression_branches_count_in_lld(self):
        start = self.obj('start', '.globl _start\n_start: ret\n')
        lib = self.shared('foo', '.globl foo\nfoo: ret\n')
        script = self.root / 'expr.ld'
        for expr, retained in [('DEFINED(foo) ? foo : 0', True),
                               ('!DEFINED(foo) ? 0 : foo', True),
                               ('DEFINED(foo)', False)]:
            script.write_text('alias = ' + expr + ';')
            for args in [[script], ['-T', script]]:
                path = self.linked([start, '--as-needed', lib, *args], flavor='ld.lld')
                self.assertEqual(b'libfoo.so' in self.needed(path), retained)

    def test_F1931_cli_defined_overrides_positional_observation(self):
        start = self.obj('start', '.globl _start\n_start: ret\n')
        script = self.root / 'expr.ld'
        for content in ['chosen = DEFINED(option) ? 3 : 1;',
                        'SECTIONS { . = 0x400000; .text : { *(.text) chosen = DEFINED(option) ? 3 : 1; } }']:
            script.write_text(content)
            for args in [[script], ['-T', script]]:
                path = self.linked([start, *args, '--defsym=option=3'], flavor='ld.lld')
                self.assertEqual(elf_symbols(elf(path))['chosen'][0], 3)

    def test_F1930_common_after_archive_upgrade_does_not_create_demand(self):
        c1 = self.obj('c1', '.comm xa,4,8\n')
        c2 = self.obj('c2', '.comm xa,16,64\n')
        strong = self.obj('strong', '.data\n.globl xa\nxa: .quad 77\n')
        archive = self.root / 'upgrade.a'
        self.checked(['ar', 'rcs', archive, strong])
        lib = self.shared('xa', '.data\n.globl xa\n.type xa,@object\nxa: .quad 55\n.size xa,8\n')
        for definition in [strong, archive]:
            path = self.linked([c1, definition, c2, '--as-needed', lib])
            self.assertNotIn(b'libxa.so', self.needed(path))

    def test_F1953_later_local_definition_cannot_drop_needed_library(self):
        start = self.obj('start', '.globl _start\n_start: call foo\n')
        lib = self.shared('foo', '.globl foo\nfoo: ret\n')
        for visibility in ['hidden', 'protected', 'internal']:
            strong = self.obj('strong', '.globl foo\n.' + visibility + ' foo\nfoo: ret\n.globl extra\nextra: ret\n')
            archive = self.root / 'late.a'
            # The late definition can arrive through archive extraction too.
            self.checked(['ar', 'rcs', archive, strong])
            extra = self.obj('extra-ref', 'call extra\n')
            path = self.linked([start, extra, '--as-needed', lib, archive])
            self.assertIn(b'libfoo.so', self.needed(path))
            for before in [False, True]:
                inputs = [start, strong, '--as-needed', lib] if before else [start, '--as-needed', lib, strong]
                path = self.linked(inputs)
                self.assertEqual(b'libfoo.so' in self.needed(path), not before)

    def chain(self, leaf_source):
        leaf = self.shared('leaf', leaf_source)
        middle = self.shared('middle', '.globl middle\nmiddle: call leaf@PLT; ret\n', [leaf])
        top = self.shared('top', '.globl top\ntop: call middle@PLT; ret\n', [middle])
        start = self.obj('start', '.globl _start\n_start: call top\n')
        return start, top, middle

    def test_F1949_indirect_references_nominate_provide_and_markers(self):
        for weak in [True, False]:
            source = '.globl leaf\nleaf: ret\n' + ('.weak' if weak else '.globl') + ' myprov, __start_wsec, __stop_wsec\n.data\n.quad myprov, __start_wsec, __stop_wsec\n'
            start, top, _ = self.chain(source)
            section = self.obj('section', '.section wsec,"aw"\n.quad 1\n')
            script = self.root / 'provide.ld'
            script.write_text('PROVIDE(myprov = 0x1234);')
            path = self.linked([start, section, script, top], ['-rpath-link', str(self.root)])
            symbols = elf_symbols(elf(path))
            self.assertEqual(symbols['myprov'][0], 0x1234)
            self.assertIn('__start_wsec', symbols)
            self.assertIn('__stop_wsec', symbols)

    def test_F1950_dropped_line_library_does_not_stop_dependency_walk(self):
        start, top, middle = self.chain('.globl leaf\nleaf: ret\n')
        ref = self.obj('ref', '.globl demand\ndemand: call leaf\n')
        for libraries in [[top, middle], [middle, top]]:
            path = self.linked([start, ref, '--copy-dt-needed-entries', '--as-needed', *libraries], ['-rpath-link', str(self.root)])
            self.assertIn(b'libleaf.so', self.needed(path))
        weak = self.obj('weak', '.weak middle\n.data\n.quad middle\n')
        path = self.linked([start, weak, '--as-needed', top, middle], ['-rpath-link', str(self.root)])
        self.assertIn(b'middle', self.checked(['readelf', '--dyn-syms', '-W', path]))

if __name__ == '__main__':
    unittest.main()
