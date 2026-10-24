#!/usr/bin/env python3
"""F180--F182 script composition and ordering reference matrices."""
from pathlib import Path
import subprocess
import unittest

from script_support import load_script

f = load_script('test-z3-scripts.py', 'third_ten_script_fixtures')


class ThirdTen(f.Scripts):
    def snapshot(self, text, lld, reference, partial=False):
        self.link(text, *(['-r'] if partial else []), lld=lld, reference=reference)
        data = (self.root / 'image').read_bytes()
        return [(n, 0 if partial else r[3], r[5], data[r[4]:r[4]+r[5]])
                for n, r in self.sections() if n.startswith(('.text', '.probe', '.tail', '.first', '.second', '.third'))]

    def test_F180_inline_and_nested_include_contexts(self):
        contexts = [
            ('top', '{payload} SECTIONS {{ .text 0x400000 : {{ *(.text) }} }}', 'value = 42;'),
            ('sections', 'SECTIONS {{ {payload} }}', '.text 0x400000 : { *(.text) } .probe : { BYTE(42); }'),
            ('output', 'SECTIONS {{ .text 0x400000 : {{ *(.text) }} .probe : {{ {payload} }} }}', 'BYTE(42); FILL(0x1234); . += 7;'),
            ('memory', 'MEMORY {{ {payload} }} SECTIONS {{ .text : {{ *(.text) }} > ram }}', 'ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000'),
            ('phdr', 'PHDRS {{ {payload} }} SECTIONS {{ .text 0x400000 : {{ *(.text) }} :code }}', 'code PT_LOAD FLAGS(5);'),
        ]
        for context, template, content in contexts:
            (self.root/'leaf file.ld').write_text('/* before */\n' + content + '\n/* after */')
            (self.root/'inner.ld').write_text('INCLUDE "leaf file.ld"')
            for lld in (False, True):
                if context == 'phdr':
                    continue # LLD rejects INCLUDE in PHDRS, independently of content.
                for partial in (False, True):
                    if context == 'memory' and partial and not lld:
                        continue # GNU rejects unassigned zero-size data/bss regions in -r.
                    with self.subTest(context=context, lld=lld, partial=partial):
                        inline = template.format(payload=content)
                        included = template.format(payload='INCLUDE inner.ld')
                        expected = self.snapshot(inline, lld, True, partial)
                        self.assertEqual(self.snapshot(included, lld, True, partial), expected)
                        self.assertEqual(self.snapshot(included, lld, False, partial), expected)
                        self.assertEqual(self.symbols().get('value', (42,))[0], 42)

    def test_F180_include_cycles_and_file_diagnostics(self):
        (self.root/'a.ld').write_text('INCLUDE b.ld')
        (self.root/'b.ld').write_text('INCLUDE a.ld')
        for body, wanted in [('INCLUDE a.ld', 'include'),
                             ('INCLUDE broken.ld', 'broken.ld')]:
            (self.root/'broken.ld').write_text('SECTIONS { .text : { BYTE( } }')
            (self.root/'script.ld').write_text(body)
            for lld in (False, True):
                linker = self.root/'ld.lld' if lld else f.BINARY
                p = subprocess.run([str(linker), '-T', 'script.ld', 'start.o', '-o', 'image'],
                    cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn(wanted, p.stderr.lower())
                self.assertNotIn('panicked', p.stderr)

    def test_F180_relative_search_and_unsupported_context(self):
        (self.root/'sub').mkdir()
        (self.root/'sub/outer.ld').write_text('INCLUDE inner.ld')
        (self.root/'sub/inner.ld').write_text('value = 99;')
        (self.root/'inner.ld').write_text('value = 42;')
        script='INCLUDE sub/outer.ld SECTIONS { .text 0x400000 : { *(.text) } }'
        for lld in (False,True):
            for reference in (True,False):
                self.link(script,lld=lld,reference=reference)
                self.assertEqual(self.symbols()['value'][0],42)
        # PHDRS is not one of the grammar contexts accepting INCLUDE.
        (self.root/'script.ld').write_text('PHDRS { INCLUDE inner.ld }')
        for linker in (f.BINARY,self.root/'ld.lld','ld',f.LLD):
            p=subprocess.run([str(linker),'-T','script.ld','start.o','-o','image'],
                cwd=self.root,env=self.env,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(p.returncode,0)



def load_tests(loader, tests, pattern):
    return unittest.TestSuite(ThirdTen(n) for n in ThirdTen.__dict__ if n.startswith('test_') and (not loader.testNamePatterns or any(__import__('fnmatch').fnmatch(n, p) for p in loader.testNamePatterns)))


if __name__ == '__main__':
    unittest.main()
