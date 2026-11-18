#!/usr/bin/env python3
"""ELF symbol metadata through assignment histories and borrowed definitions."""
import re
import unittest

from script_support import load_script

base = load_script('test-cataloged-options.py', 'metadata_support')


class Metadata(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    elf_linkers = base.CatalogedOptions.elf_linkers

    def metadata(self, names, addresses=False):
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
                    if addresses:
                        target[name] = (int(value, 16), *target[name])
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

    def test_borrowed_visibility_types_sizes_and_aliases(self):
        for bits in [64, 32]:
            target = 'i386-linux-gnu' if bits == 32 else 'x86_64-linux-gnu'
            regular = self.obj('regular', '.text\n.globl _start\n_start: ret\n', target)
            arch = ['-melf_i386'] if bits == 32 else []
            for absolute in [False, True]:
                for visibility in ['default', 'hidden', 'protected', 'internal']:
                    source = ('.text\n.globl borrowed\n.type borrowed,@function\n.size borrowed,3\n' +
                              ('' if visibility == 'default' else f'.{visibility} borrowed\n') +
                              ('.set borrowed,0x1234\n' if absolute else 'borrowed: nop; nop; ret\n'))
                    donor = self.obj('donor', source, target)
                    for output in [[], ['-shared'], ['-r']]:
                        for alias in ['none', 'defsym', 'script']:
                            options = []
                            names = {'borrowed'}
                            if alias != 'none':
                                names.add('alias')
                                if alias == 'defsym':
                                    options = ['--defsym=alias=borrowed']
                                else:
                                    (self.root / 'alias.ld').write_text('alias = borrowed;')
                                    options = ['-T', 'alias.ld']
                            for pair in self.elf_linkers():
                                with self.subTest(bits=bits, absolute=absolute, visibility=visibility,
                                                  output=output, alias=alias, pair=pair):
                                    observations = []
                                    for linker in pair:
                                        self.run_tool([linker, *arch, *output, regular,
                                                       '--just-symbols=' + donor, *options, '-o', 'out'])
                                        observations.append(self.metadata(names, addresses=True))
                                    self.assertEqual(*observations)

    def test_borrowed_tls_alias_reassignment_through_partial_link(self):
        donor = self.obj('tlsdonor', '.section .tdata,"awT",@progbits\n'
                         '.globl borrowed\n.protected borrowed\n.type borrowed,@tls_object\n'
                         'borrowed: .quad 42\n.size borrowed,8\n')
        regular = self.obj('native', '.text\n.globl f\n.type f,@function\nf: ret\n'
                           '.data\n.quad 1\n.section .tdata,"awT",@progbits\n.quad 1\n')
        (self.root / 'alias.ld').write_text('SECTIONS { .text : { *(.text) } '
            '.data : { *(.data) alias = borrowed; } } alias = f; next = alias;')
        # GNU does not import this borrowed TLS definition into the script
        # evaluator; keep that rejection distinct from LLD's supported path.
        rejected = self.run_tool([base.GNU, '-r', regular, '--just-symbols=' + donor,
                                  '-T', 'alias.ld', '-o', 'out'], success=False)
        self.assertNotEqual(rejected.returncode, 0)
        for reference, candidate in [self.elf_linkers()[1]]:
            observations = []
            for linker in [reference, candidate]:
                result = self.run_tool([linker, '-r', regular, '--just-symbols=' + donor,
                               '-T', 'alias.ld', '-o', 'out'], success=False)
                if result.returncode:
                    self.assertNotIn('panicked', result.stderr)
                    observations.append(('rejected',))
                    continue
                partial = self.metadata({'borrowed', 'alias', 'next'})
                (self.root / 'partial.o').write_bytes((self.root / 'out').read_bytes())
                self.run_tool([linker, '-shared', 'partial.o', '-o', 'out'])
                observations.append((partial, self.metadata({'borrowed', 'alias', 'next'})))
            self.assertEqual(*observations)

    def test_absolute_tls_values_follow_personality(self):
        obj = self.obj('absolute_tls', '.section .tdata,"awT",@progbits\n.quad 1\n'
                       '.globl absolute\n.type absolute,@tls_object\n.set absolute,5\n'
                       '.local local_tls\n.type local_tls,@tls_object\n.set local_tls,7\n')
        for lld, pair in enumerate(self.elf_linkers()):
            for linker in pair:
                for partial in [False, True]:
                    source = obj
                    if partial:
                        self.run_tool([linker, '-r', obj, '-o', 'partial.o'])
                        source = 'partial.o'
                    self.run_tool([linker, '-shared', source, '-o', 'out'])
                    sections = self.run_tool(['readelf', '-SW', 'out']).stdout
                    tls = int(re.search(r'\.tdata\s+PROGBITS\s+([0-9a-f]+)', sections)[1], 16)
                    table = self.run_tool(['readelf', '-sW', 'out']).stdout
                    # Absolute STT_TLS values are module-relative offsets in
                    # both Bald personalities, including after -r. GNU ld
                    # subtracts the output TLS VMA even for SHN_ABS; retain
                    # that reference observation separately from Bald's ABI
                    # policy (also covered by elf_dropped_definitions).
                    gnu_reference = not lld and linker == pair[0]
                    for name, expected in [('absolute', 5), ('local_tls', 7)]:
                        rows = [line.split() for line in table.splitlines()
                                if line.split()[-1:] == [name]]
                        self.assertTrue(rows, (linker, partial, name, table))
                        for row in rows:  # Check every .symtab/.dynsym occurrence.
                            self.assertEqual((row[3], row[6]), ('TLS', 'ABS'))
                            value = int(row[1], 16)
                            self.assertEqual((value + (tls if gnu_reference else 0)) % (1 << 64),
                                             expected, (linker, partial, name, row))

    def test_borrowed_visibility_merges_regular_declarations(self):
        for reference_visibility in ['hidden', 'protected', 'internal']:
            regular = self.obj('regular', f'.{reference_visibility} borrowed\n.data\n.quad borrowed\n')
            for definition_visibility in ['default', 'hidden', 'protected', 'internal']:
                donor = self.obj('donor', '.globl borrowed\n.type borrowed,@object\n'
                                 '.size borrowed,8\n.set borrowed,0x1234\n' +
                                 ('' if definition_visibility == 'default' else
                                  f'.{definition_visibility} borrowed\n'))
                for pair in self.elf_linkers():
                    with self.subTest(reference=reference_visibility, definition=definition_visibility,
                                      pair=pair):
                        observations = []
                        for linker in pair:
                            self.run_tool([linker, '-shared', regular, '--just-symbols=' + donor,
                                           '-o', 'out'])
                            observations.append(self.metadata({'borrowed'}, addresses=True))
                        self.assertEqual(*observations)

    def test_borrowed_object_aliases_have_their_own_size(self):
        regular = self.obj('regular', '.data\n.quad 1\n')
        for visibility in ['default', 'hidden', 'protected', 'internal']:
            donor = self.obj('donor', '.globl borrowed\n.type borrowed,@object\n'
                             '.size borrowed,64\n.set borrowed,0x1234\n' +
                             ('' if visibility == 'default' else f'.{visibility} borrowed\n'))
            for output in [['-shared'], ['-r']]:
                for alias in ['defsym', 'script']:
                    (self.root / 'alias.ld').write_text('alias = borrowed;')
                    flags = ['--defsym=alias=borrowed'] if alias == 'defsym' else ['-T', 'alias.ld']
                    for pair in self.elf_linkers():
                        with self.subTest(visibility=visibility, output=output, alias=alias, pair=pair):
                            observations = []
                            for linker in pair:
                                self.run_tool([linker, *output, regular, '--just-symbols=' + donor,
                                               *flags, '-o', 'out'])
                                observations.append(self.metadata({'borrowed', 'alias'}, addresses=True))
                            self.assertEqual(*observations)


if __name__ == '__main__':
    unittest.main()
