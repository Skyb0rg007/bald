#!/usr/bin/env python3
"""F171--F179 independent-engine and reference-linker investigation matrices.

Usage: python3 scripts/test-correctness-third-ten-wasm.py /path/to/bald-wasm
Requires clang, llvm-ar, Node 22+, and the pinned wasm-ld reference.
"""
import os
from pathlib import Path
import subprocess
import unittest

from script_support import load_script
from reference_lld import reference_lld

f = load_script('test-wasm-link-audit.py', 'third_ten_fixtures')
g = f.f
BINARY = g.BINARY
LLD = reference_lld('wasm-ld')


class ThirdTen(f.LinkingAudit):
    def tool(self, *args, env=None):
        p = subprocess.run(list(map(str, args)), env=env, capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p

    def compile(self, label, source, *flags):
        path = self.dir / (label + '.c')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool(os.environ.get('CLANG', 'clang'), '--target=wasm32', '-O1',
                  '-c', path, '-o', obj, *flags)
        return obj

    def warm(self, objects, flags, label='out'):
        out = self.dir / (label + '.wasm')
        def link(path, cache):
            return self.tool(BINARY, '--no-entry', '--stats', *flags, *objects,
                             '-o', path, env=dict(os.environ, BALD_CACHE=str(cache)))
        log = link(out, self.dir / (label + '.cache')).stderr
        fresh = self.dir / 'scratch' / out.name
        fresh.parent.mkdir(exist_ok=True)
        link(fresh, '0')
        self.assertEqual(out.read_bytes(), fresh.read_bytes(), log)
        return out, log

    def test_F171_suffix_owner_edits_removals_and_archives(self):
        for shared in (False, True):
            for archive in (False, True):
                with self.subTest(shared=shared, archive=archive):
                    cc = ['-matomics', '-mbulk-memory'] if shared else []
                    flags = ['--incremental', '-O2'] + ['--export=' + n for n in 'abcde']
                    if shared:
                        flags += ['--shared-memory', '--max-memory=262144']
                    # Duplicate owners, a suffix chain, an interior pointer, empty string.
                    states = [('prefixsuffix', 'prefixsuffix', 'suffix'),
                              ('changedvalue', 'prefixsuffix', 'suffix'),
                              ('changedvalue', 'newestvalue!', 'suffix'),
                              ('prefixsuffix', 'prefixsuffix', 'suffix'),
                              ('prefixsuffix', 'prefixsuffix', ''),
                              ('prefixsuffix', 'prefixsuffix', 'suffix')]
                    for step, strings in enumerate(states):
                        objects = [self.compile(n, 'const char *' + n + '(void){return "' + s + '";}', *cc)
                                   for n, s in zip('abc', strings)]
                        objects += [self.compile('d', 'const char *d(void){return "prefixsuffix"+6;}', *cc),
                                    self.compile('e', 'const char *e(void){return "";}', *cc)]
                        if archive:
                            lib = self.dir / 'strings.a'
                            self.tool('llvm-ar', 'rcs', lib, *objects)
                            objects = [lib]
                        out, log = self.warm(objects, flags, f'pool-{shared}-{archive}')
                        expected = [*strings, 'suffix', '']
                        expr = ('(()=>{const b=new Uint8Array(e.memory.buffer);return '
                                '[e.a(),e.b(),e.c(),e.d(),e.e()].map(p=>{let s="";'
                                'while(b[p])s+=String.fromCharCode(b[p++]);return s})})()')
                        self.assertEqual(self.execute(out, expr), expected)
                        if step == 0:
                            # Prove pooling is exercised, rather than just equal contents.
                            self.assertTrue(self.execute(out, 'e.a()===e.b() && e.c()===e.a()+6 && e.d()===e.c()'))
                        old = g.BINARY
                        try:
                            g.BINARY = LLD
                            ref = self.link(objects, *[x for x in flags if x != '--incremental'], output='reference.wasm')
                            self.assertEqual(self.execute(ref, expr), expected)
                        finally:
                            g.BINARY = old
                    # Removing a sharing owner must leave surviving pointers intact.
                    flags.remove('--export=b')
                    objects = [self.dir / (n + '.o') for n in 'acde']
                    out, _ = self.warm(objects, flags, f'pool-{shared}-{archive}')
                    self.assertTrue(self.execute(out, 'e.c()===e.a()+6 && e.d()===e.c()'))



def load_tests(loader, tests, pattern):
    return unittest.TestSuite(ThirdTen(n) for n in ThirdTen.__dict__ if n.startswith('test_') and (not loader.testNamePatterns or any(__import__('fnmatch').fnmatch(n, p) for p in loader.testNamePatterns)))


if __name__ == '__main__':
    unittest.main()
