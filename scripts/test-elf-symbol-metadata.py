#!/usr/bin/env python3
"""ELF symbol metadata through assignment histories and borrowed definitions."""
import unittest

from script_support import load_script

base = load_script('test-cataloged-options.py', 'metadata_support')


class Metadata(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    elf_linkers = base.CatalogedOptions.elf_linkers

    def metadata(self, names):
        # GNU may retain a hidden global in .dynsym where Bald localizes it.
        # Neither is externally visible; local st_other spelling is immaterial.
        symbols = self.run_tool(['readelf', '-sW', 'out']).stdout
        dynamic = self.run_tool(['readelf', '--dyn-syms', '-W', 'out']).stdout
        rows = {}
        exports = {}
        for text, target in [(symbols, rows), (dynamic, exports)]:
            for line in text.splitlines():
                fields = line.split()
                if len(fields) != 8 or fields[7] not in names:
                    continue
                _, value, size, kind, binding, visibility, _, name = fields
                visible = binding != 'LOCAL' and visibility not in ['HIDDEN', 'INTERNAL']
                if target is rows or visible:
                    target[name] = (int(size), kind,
                                    visibility if visible else 'PRIVATE')
        return rows, exports

    def test_reassigned_visibility_and_aliases(self):
        for visibility in ['hidden', 'protected', 'internal']:
            obj = self.obj('symbols', '.text\n.globl f\n.type f,@function\nf: ret\n'
                           f'.data\n.globl h,g\n.{visibility} h\n'
                           '.type h,@object\nh: .quad 1\n.type g,@object\ng: .quad 2\n')
            for section_body in [False, True]:
                for history in [
                    'a = h; a = f;',
                    'a = h; a = f; b = a;',
                    'a = h; a = f; b = a + 1;',
                    'b = a; a = h; a = f;',
                    'a = h; a = f; b = a; a = g; c = a;',
                    'a = h; a = 7; b = a;',
                    'a = h; a = f - g; b = a;',
                    'a = h; a = f; a = h; b = a;',
                    'a = f; PROVIDE(a = h); b = a;',
                    'a = 0 ? h : f; a = g; b = a;',
                ]:
                    script = ('SECTIONS { .text 0x400000 : { *(.text) ' + history +
                              ' } .data : { *(.data) } }' if section_body else
                              history + ' SECTIONS { .text 0x400000 : { *(.text) } '
                              '.data : { *(.data) } }')
                    (self.root / 'script.ld').write_text(script)
                    with self.subTest(visibility=visibility, body=section_body, history=history):
                        observations = []
                        for linker in [base.GNU, self.root / 'bald']:
                            self.run_tool([linker, '-shared', '-T', 'script.ld', obj, '-o', 'out'])
                            observations.append(self.metadata({'a', 'b', 'c'}))
                        self.assertEqual(*observations)

    def test_long_reassigned_alias_chain(self):
        obj = self.obj('symbols', '.text\n.globl f\n.type f,@function\nf: ret\n'
                       '.data\n.globl h\n.hidden h\n.type h,@object\nh: .quad 1\n')
        # Reassignments and forward references must settle without recursion or
        # repeated whole-graph walks; every alias keeps f's type and h's privacy.
        for forward in [False, True]:
            # GNU ld rejects very long reverse-order chains during its early
            # expression pass; use a short reference case for that order.
            length = 4 if forward else 2000
            indices = range(length, 0, -1) if forward else range(1, length + 1)
            script = ('a0 = h; a0 = f; ' +
                      ''.join(f'a{i} = a{i - 1}; ' for i in indices) +
                      ' SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } }')
            (self.root / 'script.ld').write_text(script)
            observations = []
            for linker in [base.GNU, self.root / 'bald']:
                self.run_tool([linker, '-shared', '-T', 'script.ld', obj, '-o', 'out'])
                observations.append(self.metadata({'a0', f'a{length // 2}', f'a{length}'}))
            self.assertEqual(*observations)
        script = ('a0 = h; a0 = f; ' +
                  ''.join(f'a{i} = a{i - 1}; ' for i in range(2000, 0, -1)) +
                  ' SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } }')
        (self.root / 'script.ld').write_text(script)
        self.run_tool([self.root / 'bald', '-shared', '-T', 'script.ld', obj, '-o', 'out'])
        symbols, exports = self.metadata({'a0', 'a1000', 'a2000'})
        self.assertEqual(symbols, {name: (0, 'FUNC', 'PRIVATE')
                                  for name in ['a0', 'a1000', 'a2000']})
        self.assertEqual(exports, {})

    def test_visibility_strengthens_through_earlier_aliases(self):
        obj = self.obj('symbols', '.text\n.globl f\n.type f,@function\nf: ret\n'
                       '.data\n.globl h,p,i\n.hidden h\n.protected p\n.internal i\n'
                       '.type h,@object\nh: .quad 1\n.type p,@object\np: .quad 2\n'
                       '.type i,@object\ni: .quad 3\n')
        for history in ['a = p; a = f; b = a; a = h; c = a;',
                        'a = h; a = f; b = a; a = p; c = a;',
                        'a = p; a = i; a = f; b = a;']:
            (self.root / 'script.ld').write_text(history +
                ' SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } }')
            observations = []
            for linker in [base.GNU, self.root / 'bald']:
                self.run_tool([linker, '-shared', '-T', 'script.ld', obj, '-o', 'out'])
                observations.append(self.metadata({'a', 'b', 'c'}))
            self.assertEqual(*observations)


if __name__ == '__main__':
    unittest.main()
