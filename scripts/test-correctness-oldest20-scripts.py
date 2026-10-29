#!/usr/bin/env python3
"""Differential regressions for F1281/F1283/F1296/F1300."""
from pathlib import Path
import sys
import re
import shutil
import struct
import os
import json
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Scripts(Audit):
    reference_only = False

    def record(self, row):
        if os.environ.get('BALD_OLDEST20_SCRIPT_CASES'):
            with open(os.environ['BALD_OLDEST20_SCRIPT_CASES'], 'a') as stream:
                stream.write(json.dumps({'test': self.id(), **row}) + '\n')

    def script(self, text, name='script.ld'):
        path = self.root / name
        path.write_text(text + '\n')
        return path

    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, reference=reference or self.reference_only,
                                  output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Elf(image)

    def pair(self, flavor, objects, flags, names):
        expected = self.linked(flavor, objects, flags, reference=True, output='oracle')
        actual = self.linked(flavor, objects, flags, output='candidate')
        def values(image):
            symbols = image.symbols()
            return {n: (v - symbols['_start'][0] if v >= 0x100000 else v)
                    for n in names for v in [symbols[n][0]]}
        self.assertEqual(values(actual), values(expected))
        return actual, expected

    def test_f1281_weak_as_needed_defsym_target_is_not_silently_zero(self):
        shared = self.obj('provider', '.globl foo\n.type foo,@function\nfoo:mov $42,%eax;ret\n')
        self.checked(['ld', '-shared', shared, '-o', self.root / 'provider.so'])
        for weak in [False, True]:
            entry = self.obj('entry', '.globl _start\n' + ('.weak foo\n' if weak else '') +
                             '_start:call alias\n' + ('.quad foo\n' if weak else ''))
            for extra in [[], ['-z', 'dynamic-undefined-weak'], ['-z', 'nodynamic-undefined-weak']]:
                flags = ['-pie', *extra, '--as-needed', self.root / 'provider.so', '--defsym=alias=foo']
                oracle, _ = self.link('bald', [entry], flags, reference=True, output='oracle')
                actual, _ = self.link('bald', [entry], flags, reference=self.reference_only)
                self.assertNotEqual(oracle.returncode, 0)
                self.assertNotEqual(actual.returncode, 0, actual.stderr.decode(errors='replace'))
        strong = self.obj('strong', '.globl _start\n_start:call foo;call alias\n')
        for flavor in ['bald']:
            self.pair(flavor, [strong], ['-pie', '--no-as-needed', self.root / 'provider.so', '--defsym=alias=foo'], ['alias'])

    def test_f1283_positional_assignments_and_all_defsym_forms(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        for flavor in ['bald', 'ld.lld']:
            for assignment in ['same = 52;', 'other = 52;', 'PROVIDE(other = _start);']:
                script = self.script(assignment)
                for rhs in ['7', '3+4', '_start']:
                    for before in [False, True]:
                        flags = ['--defsym=same=' + rhs, script] if before else [script, '--defsym=same=' + rhs]
                        with self.subTest(flavor=flavor, assignment=assignment, rhs=rhs, before=before):
                            self.pair(flavor, [entry], flags, ['same'])

    def test_f1283_positional_alias_observations_and_distinct_defsyms(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        script = self.script('seen = same; same = 52; after = same;')
        for flavor in ['bald', 'ld.lld']:
            self.pair(flavor, [entry], ['--defsym=same=7', script], ['seen', 'same', 'after'])
            other = self.script('other = 52;', 'other.ld')
            self.pair(flavor, [entry], [other, '--defsym=first=99', '--defsym=second=5'], ['other', 'first', 'second'])

    def test_f1296_gnu_insert_assignments_follow_numeric_defsyms(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        for body in [False, True]:
            for rhs in ['256', '128+128', '_start']:
                for before in [False, True]:
                    script = self.script('SECTIONS { ' + ('.extra : { marker = 5; }' if body else 'marker = 5;') + ' } INSERT AFTER .text;')
                    flags = ['--defsym=marker=' + rhs, '-T', script] if before else ['-T', script, '--defsym=marker=' + rhs]
                    with self.subTest(body=body, rhs=rhs, before=before):
                        self.pair('bald', [entry], flags, ['marker'])
        script = self.script('SECTIONS { .text 0x400000 : { *(.text) } marker = 5; }')
        for flavor in ['bald', 'ld.lld']:
            for before in [False, True]:
                flags = ['--defsym=marker=256', '-T', script] if before else ['-T', script, '--defsym=marker=256']
                self.pair(flavor, [entry], flags, ['marker'])

    def test_f1296_insert_observes_cli_definition_before_overwriting_it(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        script = self.script('SECTIONS { seen = DEFINED(marker) ? marker : 99; marker = 5; after = marker; } INSERT AFTER .text;')
        for rhs in ['256', '128+128']:
            for before in [False, True]:
                flags = ['--defsym=marker=' + rhs, '-T', script] if before else ['-T', script, '--defsym=marker=' + rhs]
                self.pair('bald', [entry], flags, ['seen', 'marker', 'after'])

    def test_f1296_retained_insert_edits_match_fresh_and_null(self):
        if self.reference_only:
            self.skipTest('candidate-only route proof')
        entry = self.obj('entry', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n')
        script = self.script('SECTIONS { marker = 5; } INSERT AFTER .text;')
        flags = ['-T', script, '--defsym=marker=256']
        for value in [5, 9]:
            script.write_text('SECTIONS { marker = ' + str(value) + '; } INSERT AFTER .text;\n')
            image, _ = self.compare('bald', [entry], flags)
            self.assertEqual(Elf(image).symbols()['marker'][0], value)
            image, stderr = self.compare('bald', [entry], flags)
            self.assertIn('bald: null-link:', stderr)
            self.assertEqual(self.tool([image]).returncode, 42)

    def test_f1300_gnu_queries_of_default_sections_emptied_by_gc(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        data = self.obj('data', '.data\n.globl dead\ndead:.quad 1\n.bss\n.globl zero\nzero:.zero 16\n')
        for section in ['.data', '.bss', '.init', '.fini', '.rodata', '.rodata1', '.data1', '.tdata', '.tbss', '.init_array', '.fini_array', '.preinit_array', '.ctors', '.dtors', '.jcr', '.data.rel.ro', '.lrodata', '.ldata', '.lbss']:
            for query in ['ADDR', 'SIZEOF', 'ALIGNOF', 'LOADADDR']:
                script = self.script('answer = ' + query + '(' + section + ')' + (' - ADDR(.text)' if query in ['ADDR', 'LOADADDR'] else '') + ';')
                for objects in [[entry], [entry, data]]:
                    with self.subTest(section=section, query=query, objects=len(objects)):
                        self.pair('bald', objects, [script, '--gc-sections'], ['answer'])
        invalid = self.script('answer = ADDR(.nonexistent);')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, _ = self.link(flavor, [entry], [invalid, '--gc-sections'], reference=reference or self.reference_only)
                self.assertNotEqual(result.returncode, 0)


    def test_f1300_all_canonical_default_descriptions_and_real_execution(self):
        targets = [('x86_64', 'x86_64-linux-gnu', 'ld', [], '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n'),
                   ('i386', 'i386-linux-gnu', 'ld', ['-m', 'elf_i386'], '.globl _start\n_start:mov $1,%eax;mov $42,%ebx;int $0x80\n'),
                   ('aarch64', 'aarch64-linux-gnu', 'aarch64-linux-gnu-ld', [], '.globl _start\n_start:mov x8,#93;mov x0,#42;svc #0\n'),
                   ('riscv64', 'riscv64-linux-gnu', 'riscv64-linux-gnu-ld', [], '.globl _start\n_start:li a7,93;li a0,42;ecall\n')]
        for arch, target, reference, emulation, text in targets:
            if not shutil.which(reference):
                continue
            entry = self.obj('entry-' + arch, text, target=target)
            for mode in [[], ['-shared'], ['-N']]:
                listing = self.checked([reference, *emulation, *mode, '--verbose']).decode()
                names = list(dict.fromkeys(re.findall(r'^\s*(\.[\w.-]+)\s+(?:0\s+|ALIGN[^\n]*\s+)?(?::|\(INFO\))', listing, re.M)))
                self.assertGreater(len(names), 60)
                self.record({'kind': 'canonical-list', 'arch': arch, 'mode': mode, 'reference': reference, 'names': names})
                for name in names:
                    script = self.script('qa = ADDR(' + name + '); ql = LOADADDR(' + name + '); qs = SIZEOF(' + name + '); qn = ALIGNOF(' + name + '); qt = ADDR(.text); qh = SIZEOF_HEADERS;')
                    parsed = []
                    for oracle in [True, False]:
                        output = self.root / ('oracle' if oracle else 'candidate')
                        if oracle or self.reference_only:
                            result = self.tool([reference, *emulation, *mode, entry, script, '--gc-sections', '-o', output])
                        else:
                            result, output = self.link('bald', [entry], [*emulation, *mode, script, '--gc-sections'], output='candidate')
                        with self.subTest(arch=arch, mode=mode, name=name, oracle=oracle):
                            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                        if result.returncode:
                            continue
                        image = Elf(output)
                        symbols = image.symbols()
                        values = {n: symbols[n][0] for n in ['qa', 'ql', 'qs', 'qn', 'qt', 'qh']}
                        self.assertEqual(values['qa'], values['ql'], (arch, mode, name, values))
                        if name not in image.sections or image.sections[name][5] == 0:
                            self.assertEqual(values['qs'], 0, (arch, mode, name, values))
                        else:
                            self.assertEqual(values['qs'], image.sections[name][5])
                        if arch in ['x86_64', 'i386'] and not mode:
                            self.assertFalse(any(row[0] in [2, 3] for row in image.segments), (name, image.segments))
                            self.assertEqual(self.tool([output]).returncode, 42, (name, image.segments))
                        parsed.append((image, values))
                    if len(parsed) != 2:
                        continue
                    expected, actual = parsed
                    self.record({'kind': 'canonical-query', 'arch': arch, 'mode': mode, 'section': name,
                                 'reference_values': expected[1], 'candidate_values': actual[1],
                                 'candidate_program_headers': actual[0].segments})
                    with self.subTest(arch=arch, mode=mode, name=name):
                        self.assertEqual(actual[1]['qn'], expected[1]['qn'])
                        if arch in ['x86_64', 'i386'] and not mode:
                            ev, av = expected[1], actual[1]
                            if ev['qa'] == 0:
                                self.assertEqual(av['qa'], 0)
                            elif ev['qa'] < ev['qt']:
                                # Metadata begins after the tool's own PHDR table.
                                self.assertEqual(av['qa'] - av['qh'], ev['qa'] - ev['qh'])
                            else:
                                self.assertEqual(av['qa'] - av['qt'], ev['qa'] - ev['qt'])
                        if name.startswith(('.debug', '.stab')) or name in ['.line', '.comment', '.gnu.attributes', '.ARM.attributes', '.note.gnu.arm.ident']:
                            self.assertEqual(actual[1]['qa'], expected[1]['qa'])
            for absent in ['.not_declared', '.note.custom', '.note.ABI-tag', '.text.child', '.data.child', '.iplt' if arch in ['x86_64', 'i386'] else '.ldata']:
                script = self.script('qa = ADDR(' + absent + ');')
                for oracle in [True, False]:
                    result = self.tool([reference, *emulation, entry, script, '--gc-sections', '-o', self.root / 'oracle']) if oracle or self.reference_only else self.link('bald', [entry], [*emulation, script, '--gc-sections'])[0]
                    self.assertNotEqual(result.returncode, 0, (arch, absent, oracle))

    def test_f1300_headerless_queries_preserve_values_and_payloads(self):
        obj = self.obj('raw-query', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n.data\n.globl keep\nkeep:.quad qa,ql,qs,qn\n')
        for kind in ['binary', 'ihex', 'srec']:
            for section in ['.data', '.bss', '.got', '.got.plt', '.interp', '.dynsym', '.dynamic', '.rela.dyn', '.eh_frame', '.debug_info']:
                script = self.script('qa = ADDR(' + section + '); ql = LOADADDR(' + section + '); qs = SIZEOF(' + section + '); qn = ALIGNOF(' + section + ');')
                images = []
                for reference in [True, False]:
                    output = 'oracle' if reference else 'candidate'
                    result, path = self.link('bald', [obj], [script, '--gc-sections', '-u', 'keep', '--section-start=.text=0x400000', '--oformat=' + kind], reference=reference or self.reference_only, output=output)
                    with self.subTest(kind=kind, section=section, reference=reference):
                        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                    if result.returncode:
                        continue
                    if kind != 'binary':
                        converted = self.root / (output + '.bin')
                        self.checked(['objcopy', '-I', kind, '-O', 'binary', path, converted])
                        path = converted
                    images.append(path.read_bytes())
                if len(images) == 2:
                    with self.subTest(kind=kind, section=section):
                        normalized = []
                        code = bytes.fromhex('b83c000000bf2a0000000f05')
                        for image in images:
                            self.assertEqual(image[:len(code)], code)
                            self.assertFalse(any(image[len(code):-32]))
                            qa, ql, qs, qn = struct.unpack('<4Q', image[-32:])
                            data_address = 0x400000 + len(image) - 32
                            if section in ['.data', '.got', '.got.plt', '.dynamic']:
                                self.assertEqual(qa, data_address)
                                base = data_address
                            elif section == '.bss':
                                self.assertEqual(qa, data_address + 32)
                                base = data_address
                            elif section == '.eh_frame':
                                self.assertEqual(qa, 0x401000)
                                base = 0x401000
                            elif section == '.debug_info':
                                self.assertEqual(qa, 0)
                                base = 0
                            else:
                                self.assertEqual(qa, 0x400000)
                                base = 0x400000
                            self.assertEqual(ql, qa)
                            normalized.append((qa - base, ql - base, qs, qn))
                        self.assertEqual(normalized[1], normalized[0])
                        self.record({'kind': 'headerless-query', 'format': kind, 'section': section,
                                     'normalized_values': normalized, 'image_bytes': list(map(len, images)),
                                     'data_offsets': [len(image) - 32 for image in images]})

    def test_f1300_insert_scripts_keep_default_query_descriptions(self):
        entry = self.obj('insert-query', '.globl _start\n.text\n_start:ret\n'
                         '.section .foo,"a"\n.long 1\n.bss\n.zero 1\n')
        queries = ('qa = ADDR(.gnu.build.attributes); ql = LOADADDR(.gnu.build.attributes); '
                   'qs = SIZEOF(.gnu.build.attributes); qn = ALIGNOF(.gnu.build.attributes); '
                   'qb = ADDR(.bss); qz = SIZEOF(.bss);')
        for body in ['.inserted : { *(.foo) }',
                     '.inserted 0x403000 : { *(.foo) }',
                     '. = ALIGN(0x1000); .inserted : { *(.foo) }']:
            script = self.script('SECTIONS { ' + body + ' ' + queries + ' } INSERT AFTER .text;')
            with self.subTest(body=body):
                names = ['qa', 'ql', 'qs', 'qn', 'qb', 'qz']
                actual, expected = self.pair('bald', [entry], ['-T', script], names)
                self.record({'kind': 'insert-query', 'body': body,
                             'reference_values': {name: expected.symbols()[name][0] for name in names},
                             'candidate_values': {name: actual.symbols()[name][0] for name in names}})
        replacement = self.script('SECTIONS { .text : { *(.text) } ' + queries + ' }')
        for oracle in [False, True]:
            result, _ = self.link('bald', [entry], ['-T', replacement],
                                  reference=oracle or self.reference_only)
            self.assertNotEqual(result.returncode, 0)

    def test_f1300_retained_default_query_edits_match_fresh_and_null(self):
        if self.reference_only:
            self.skipTest('candidate-only route proof')
        entry = self.obj('entry', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n')
        data = self.obj('data', '.data\n.quad 7\n.bss\n.zero 8\n')
        script = self.script('answer = SIZEOF(.data);')
        for expression in ['SIZEOF(.data)', 'ADDR(.bss) - ADDR(.text)', 'ALIGNOF(.bss)']:
            script.write_text('answer = ' + expression + ';\n')
            expected = self.linked('bald', [entry, data], [script, '--gc-sections'], reference=True, output='oracle')
            image, _ = self.compare('bald', [entry, data], [script, '--gc-sections'])
            self.assertEqual(Elf(image).symbols()['answer'][0], expected.symbols()['answer'][0])
            image, stderr = self.compare('bald', [entry, data], [script, '--gc-sections'])
            self.assertIn('bald: null-link:', stderr)
            self.assertEqual(self.tool([image]).returncode, 42)
        script.write_text('answer = ADDR(.nonexistent);\n')
        self.compare('bald', [entry, data], [script, '--gc-sections'], success=False)


if __name__ == '__main__':
    Scripts.reference_only = '--reference-only' in sys.argv
    if Scripts.reference_only:
        sys.argv.remove('--reference-only')
    Scripts.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
