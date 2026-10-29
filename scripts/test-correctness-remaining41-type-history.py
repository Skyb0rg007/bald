#!/usr/bin/env python3
"""GNU DSO nomination uses the regular type visible at the library's load."""
from pathlib import Path
import itertools
import shutil
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class History(Audit):
    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)
        self.refs = self.root / 'refs'
        self.refs.mkdir()
        (self.refs / 'ld').symlink_to(shutil.which('ld'))
        self.libs = {}
        self.strong = {}
        self.main = {}
        for kind in ['object', 'func']:
            body = 'int status=7; int lib_call(void){return status;}' if kind == 'object' else 'int status(void){return 7;} int lib_call(void){return status();}'
            source = self.cc('library-' + kind, body, ['-fPIC'])
            lib = self.root / ('lib' + kind + '.so')
            self.checked(['gcc', '-shared', '-Wl,-soname,' + lib.name, source, '-o', lib])
            self.libs[kind] = lib
            self.strong[kind] = self.cc('strong-' + kind, 'int status=5;' if kind == 'object' else 'int status(void){return 5;}')
            declaration, use = ('extern int status;', 'status') if kind == 'object' else ('int status(void);', 'status()')
            self.main[kind] = self.cc('main-' + kind, declaration + 'int lib_call(void);int main(){return ' + use + '+lib_call()==12?42:3;}')
        self.weak = {kind: self.obj('weak-' + kind, '.weak status\n' + ('.text\n.type status,@function\n.size status,6\nstatus: mov $3,%eax;ret\n' if kind == 'func' else '.data\n' + ('.type status,@object\n' if kind == 'object' else '') + '.size status,4\nstatus: .long 3\n')) for kind in ['object', 'func', 'notype']}

    def cc(self, name, text, flags=()):
        source = self.root / (name + '.c')
        source.write_text(text)
        output = source.with_suffix('.o')
        self.checked(['gcc', '-c', *flags, source, '-o', output])
        return output

    def executable(self, objects, reference=False, warm=False, output='program', incremental=False):
        command = ['gcc', '-B' + str(self.refs if reference else self.root) + '/', '-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root), *objects, '-o', self.root / output]
        if not reference:
            command += ['-Wl,--no-fork,--threads=1']
        if warm or incremental:
            command += ['-Wl,--incremental']
        if warm:
            command += ['-Wl,--stats']
        result = self.tool(command, cache=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return self.root / output

    def check_order(self, order, final, dso_types, retained=False, main=None):
        objects = [self.main[final] if main is None else main, *order]
        expected = None
        for reference in ([True] if REFERENCE_ONLY else [True, False]):
            path = self.executable(objects, reference)
            symbol = Elf(path).symbols(dynamic=True).get('status')
            exported = symbol is not None
            facts = {'exported': exported, 'symbol': symbol[1:4] if symbol else None}
            # Different regular/library types may intentionally remain exported
            # when GNU read the library first. Inspect those facts without a bad call.
            if not exported or all(kind == final for kind in dso_types):
                facts['runtime'] = self.tool(['env', 'LD_LIBRARY_PATH=' + str(self.root), path]).returncode
            if reference:
                expected = facts
            else:
                self.assertEqual(facts, expected, [p.name for p in order])
                if retained:
                    warm = self.executable(objects, warm=True)
                    fresh = self.executable(objects, output='fresh/program', incremental=True)
                    self.assertEqual(warm.read_bytes(), fresh.read_bytes())
                    before = warm.read_bytes()
                    self.executable(objects, warm=True)
                    self.assertEqual(warm.read_bytes(), before)

    def test_weak_strong_library_permutations(self):
        for weak in ['object', 'func']:
            dso = 'func' if weak == 'object' else 'object'
            for final in ['object', 'func']:
                sequence = [self.weak[weak], self.libs[dso], self.strong[final]]
                for order in itertools.permutations(sequence):
                    with self.subTest(weak=weak, dso=dso, final=final, order=[p.name for p in order]):
                        self.check_order(order, final, [dso], retained=tuple(sequence) == order)

    def test_first_weak_and_notype_determine_prior_type(self):
        for first, second in [('notype', 'object'), ('object', 'notype'), ('func', 'object'), ('object', 'func')]:
            for dso in ['object', 'func']:
                with self.subTest(first=first, second=second, dso=dso):
                    self.check_order([self.weak[first], self.weak[second], self.libs[dso], self.strong['object']], 'object', [dso])

    def test_mixed_providers_nominate_independently(self):
        for weak in ['object', 'func']:
            other = 'func' if weak == 'object' else 'object'
            a, b, w, strong = self.libs[other], self.libs[weak], self.weak[weak], self.strong[weak]
            for order, types in [([w, a, b, strong], [other, weak]), ([a, w, b, strong], [other, weak]), ([w, a, strong, b], [other, weak])]:
                with self.subTest(weak=weak, order=[p.name for p in order]):
                    self.check_order(order, weak, types)

    def test_common_history_before_late_strong(self):
        common = self.obj('common', '.comm status,4,4\n')
        for order in [[self.weak['func'], common, self.libs['func'], self.strong['object']], [common, self.weak['func'], self.libs['func'], self.strong['object']], [self.weak['func'], self.libs['object'], common, self.strong['object']]]:
            types = ['func'] if self.libs['func'] in order else ['object']
            with self.subTest(order=[p.name for p in order]):
                self.check_order(order, 'object', types)
        untyped = self.obj('strong-notype', '.data\n.globl status\nstatus: .long 5\n')
        absolute = self.obj('strong-absolute', '.globl status\n.set status,5\n')
        safe_main = self.cc('absolute-main', 'int lib_call(void);int main(){return lib_call()==7?42:3;}')
        for strong in [untyped, absolute]:
            for order in [[self.weak['object'], self.libs['func'], strong], [self.weak['object'], strong, self.libs['func']]]:
                with self.subTest(strong=strong.name, order=[p.name for p in order]):
                    self.check_order(order, 'object', ['func'], retained=True, main=safe_main if strong == absolute else None)


if __name__ == '__main__':
    unittest.main()
