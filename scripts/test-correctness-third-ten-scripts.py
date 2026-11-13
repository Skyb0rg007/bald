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

    def test_F181_fill_spelling_and_repetition(self):
        expressions = ['0x90', '0x0090', '0Xabc', '(0x1234)', '+(0x1234)',
                       '/*leading*/0x12/*trailing*/', '0x123456789abcdef01234',
                       '+((0x000123456789abcdef01234))', '0x90+0', '0x90|0',
                       '144', '-0x90', '~0x90', '0x10K', '1?0x12:0x34']
        for lld in (False, True):
            for expression in expressions:
                # LLD constrains integer fill values to 32 bits.
                if lld and len(expression.replace('(', '').replace(')', '').replace('+','')) > 18:
                    continue
                for body in (f'BYTE(0xaa); . += 17; }} = {expression}',
                             f'BYTE(0xaa); FILL({expression}); . += 17; }}'):
                    if lld and ('-0x90' == expression or '~0x90' == expression or '0x10K' == expression or (body.endswith(expression) and expression not in ['0x90','0x0090','0Xabc','144'])):
                        continue
                    script = ('SECTIONS { .text 0x400000 : { *(.text) } .probe : { ' + body +
                              ' .tail : { BYTE(0xbb); } }')
                    for partial in (False, True):
                        with self.subTest(lld=lld, expression=expression, body=body, partial=partial):
                            expected = self.snapshot(script, lld, True, partial)
                            self.assertEqual(self.snapshot(script, lld, False, partial), expected)

    def test_F181_big_endian_pattern_order(self):
        import struct
        import os
        (self.root/'ppc.s').write_text('.text\n.globl _start\n_start: blr\n')
        self.run_tool(os.environ.get('CLANG','clang'),'--target=powerpc64-linux-gnu','-c','ppc.s','-o','ppc.o')
        text='SECTIONS { .text 0x10000 : { *(.text) } .probe : { BYTE(0xaa); FILL(0x1234); . += 17; } }'
        def payload():
            data=(self.root/'image').read_bytes()
            self.assertEqual(data[5],2)
            off=struct.unpack_from('>Q',data,40)[0]
            size,count,names=struct.unpack_from('>HHH',data,58)
            rows=[struct.unpack_from('>IIQQQQIIQQ',data,off+i*size) for i in range(count)]
            strings=rows[names];strings=data[strings[4]:strings[4]+strings[5]]
            row=next(r for r in rows if strings[r[0]:].split(b'\0',1)[0]==b'.probe')
            return data[row[4]:row[4]+row[5]]
        for partial in (False,True):
            flags=['-r'] if partial else []
            self.link(text,*flags,lld=True,reference=True,objects=('ppc.o',))
            expected=payload()
            self.link(text,*flags,lld=True,objects=('ppc.o',))
            self.assertEqual(payload(),expected)
            self.link(text,*flags,objects=('ppc.o',))
            self.assertEqual(payload(),b'\xaa'+(b'\x12\x34'*9)[:17])

    def test_F181_unaligned_sections_and_fill_resets(self):
        for lld in (False,True):
            for address in range(0x500001,0x500005):
                for prefix in (1,3,5):
                    for trailer in ('','=0x90'):
                        body='BYTE(0xaa);'*prefix+' . += 3; FILL(0x1234); . += 7; BYTE(0xbb); FILL(0xaabbcc); . += 9;'
                        text='SECTIONS { .text 0x400000 : { *(.text) } .probe '+hex(address)+' : { '+body+' } '+trailer+' }'
                        with self.subTest(lld=lld,address=address,prefix=prefix,trailer=trailer):
                            expected=self.snapshot(text,lld,True)
                            self.assertEqual(self.snapshot(text,lld,False),expected)

    def test_F182_insert_group_anchor_matrix(self):
        cases = [
            '.first : { BYTE(1); } } INSERT BEFORE .text;',
            '.text : { *(.text) } } INSERT BEFORE .text;',
            '.first : { BYTE(1); } } INSERT AFTER .text; SECTIONS { .second : { BYTE(2); } } INSERT AFTER .first;',
            '.second : { BYTE(2); } } INSERT BEFORE .first; SECTIONS { .first : { BYTE(1); } } INSERT BEFORE .text;',
            '.first : { BYTE(1); } } INSERT AFTER .second; SECTIONS { .second : { BYTE(2); } } INSERT AFTER .first;',
            '.first : { BYTE(1); } } INSERT BEFORE .second; SECTIONS { .second : { BYTE(2); } } INSERT BEFORE .first;',
            '.first : { BYTE(1); } } INSERT BEFORE .missing;',
            '.first : { BYTE(1); } } INSERT BEFORE .first;',
            '.empty : { } } INSERT BEFORE .text; SECTIONS { .first : { BYTE(1); } } INSERT AFTER .empty;',
            '.empty : { *(.absent) } } INSERT BEFORE .text; SECTIONS { .first : { BYTE(1); } } INSERT AFTER .empty;',
            '.first : { BYTE(1); } } INSERT AFTER .init;',
            '.first : { BYTE(1); } .first : { BYTE(2); } } INSERT BEFORE .text;',
        ]
        for lld in (False, True):
            for case in cases:
                script = 'SECTIONS { ' + case
                (self.root/'script.ld').write_text(script)
                outcomes = []
                for reference in (True, False):
                    linker = f.LLD if reference and lld else 'ld' if reference else self.root/'ld.lld' if lld else f.BINARY
                    p = subprocess.run([str(linker), '-T', 'script.ld', 'start.o', '-o', 'image'],
                        cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)
                    self.assertNotIn('panicked', p.stderr)
                    outcomes.append((p.returncode == 0, [n for n,r in self.sections() if n in ('.first','.second','.text')] if p.returncode == 0 else []))
                with self.subTest(lld=lld, case=case):
                    cyclic = ('.second;' in case and 'AFTER .first;' in case or
                              'BEFORE .second;' in case and 'BEFORE .first;' in case)
                    if cyclic and not lld:
                        # GNU rejects cycles without an independent anchor; LLD
                        # applies INSERT groups in document order, checked below.
                        self.assertFalse(outcomes[1][0])
                    elif case.startswith('.second') and not lld:
                        # GNU drops .second here. Keep both explicit BYTE payloads
                        # and honor the transitive placement instead.
                        self.assertEqual(outcomes[1], (True, ['.second','.first','.text']))
                    else:
                        self.assertEqual(outcomes[1], outcomes[0])


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(ThirdTen(n) for n in ThirdTen.__dict__ if n.startswith('test_') and (not loader.testNamePatterns or any(__import__('fnmatch').fnmatch(n, p) for p in loader.testNamePatterns)))


if __name__ == '__main__':
    unittest.main()
