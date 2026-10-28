#!/usr/bin/env python3
"""F683: distinguish real PROVIDE demand from later assignment placeholders."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit, elf

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--report', type=Path)
args, rest = parser.parse_known_args()
Audit.binary = args.bald.resolve()
sys.argv = [sys.argv[0], *rest]
LINKS = []


class Provides(Audit):
    def link(self, flavor, objects, flags=(), output='out', warm=False, reference=False):
        result, image = super().link(flavor, objects, flags, output, warm, reference)
        self.assertNotIn(b'panicked', result.stderr)
        LINKS.append({'test': self.id(), 'reference': reference, 'flags': list(map(str, flags)),
                      'status': result.returncode, 'stderr': result.stderr.decode(errors='replace')})
        return result, image

    def names(self, image):
        return {line.split()[-1] for line in self.checked(['nm', image]).decode().splitlines()}

    def object(self, demand='', definition=''):
        return self.obj('input', '.section .text.start,"ax"\n.globl _start\n_start: ret\n'
                        + ('.quad ' + demand + '\n' if demand else '') + definition
                        + '.section .text.f,"ax"\n.globl f\nf: ret\n'
                        + '.section .text.g,"ax"\n.globl g\ng: ret\n')

    def script(self, declarations, placement='top'):
        path = self.root / 'script.ld'
        path.write_text('ENTRY(_start) ' + (declarations if placement == 'top' else '')
                        + ' SECTIONS { . = 0x10000; '
                        + (declarations if placement == 'sections' else '')
                        + ' .text : { *(.text*) '
                        + (declarations if placement == 'output' else '') + ' } }')
        return path

    def observe(self, obj, script, flags=(), cache=False):
        observations = []
        for reference in [True, False]:
            result, image = self.link('ld.lld', [obj], ['--gc-sections', '-T', script, *flags],
                                      reference=reference, warm=cache and not reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            observations.append(self.names(image).intersection(['f', 'g', 'alias', 'outer', 'x']))
        self.assertEqual(*observations)
        return observations[0]

    def test_unused_overridden_provides_do_not_retain_handlers(self):
        cases = [
            ('PROVIDE(alias = f); alias = 42;', set()),
            ('alias = 42; PROVIDE(alias = f);', set()),
            ('PROVIDE(alias = f); HIDDEN(alias = 42);', set()),
            ('PROVIDE_HIDDEN(alias = f); alias = 42;', set()),
            ('PROVIDE(alias = f); alias = g;', {'g'}),
            ('PROVIDE(alias = f); alias = 42; PROVIDE(alias = g);', set()),
            ('PROVIDE(alias = outer); alias = 42; PROVIDE(outer = f);', set()),
        ]
        for placement in ['top', 'sections', 'output']:
            for declaration, handlers in cases:
                with self.subTest(placement=placement, declaration=declaration):
                    names = self.observe(self.object(), self.script(declaration, placement))
                    self.assertEqual(names.intersection(['f', 'g']), handlers)

    def test_real_demand_preserves_even_overridden_provide_reads(self):
        cases = [
            ('PROVIDE(alias = f); alias = 42;', {'f'}),
            ('alias = 42; PROVIDE(alias = f);', {'f'}),
            ('PROVIDE(alias = f); HIDDEN(alias = 42);', {'f'}),
            ('PROVIDE(alias = f); alias = g;', {'f', 'g'}),
            ('PROVIDE(alias = f); alias = 42; PROVIDE(alias = g);', {'f', 'g'}),
            ('PROVIDE(alias = outer); PROVIDE(outer = f); alias = 42;', {'f'}),
        ]
        for demand in ['relocation', 'forced', 'script']:
            for declaration, handlers in cases:
                with self.subTest(demand=demand, declaration=declaration):
                    obj = self.object('alias' if demand == 'relocation' else '')
                    script = self.script(declaration + (' x = alias;' if demand == 'script' else ''))
                    names = self.observe(obj, script, ['-u', 'alias'] if demand == 'forced' else [])
                    self.assertEqual(names.intersection(['f', 'g']), handlers)

    def test_input_definitions_block_provides_and_weak_refs_activate_them(self):
        for binding in ['globl', 'weak']:
            obj = self.object('alias', f'.data\n.{binding} alias\nalias: .quad 42\n')
            names = self.observe(obj, self.script('PROVIDE(alias = f);'))
            self.assertNotIn('f', names)
        obj = self.object('', '.weak alias\n')
        names = self.observe(obj, self.script('PROVIDE(alias = f); alias = 42;'))
        self.assertIn('f', names)

    def test_defsym_demand_and_unused_overrides(self):
        for demanded in [False, True]:
            for value in ['42', '_start']:
                with self.subTest(demanded=demanded, value=value):
                    names = self.observe(self.object('alias' if demanded else ''),
                                         self.script('PROVIDE(alias = f);'),
                                         ['--defsym=alias=' + value])
                    self.assertEqual('f' in names, demanded)

    def test_phdr_at_demands_provide_but_early_flags_do_not(self):
        obj = self.object()
        script = self.root / 'phdr.ld'
        script.write_text('ENTRY(_start) PROVIDE(alias = f); PHDRS { t PT_LOAD AT(alias); } '
                          'SECTIONS { .text 0x10000 : { *(.text*) } :t }')
        names = self.observe(obj, script)
        self.assertIn('f', names)
        script.write_text('ENTRY(_start) PROVIDE(alias = 5); PHDRS { t PT_LOAD FLAGS(alias); } '
                          'SECTIONS { .text 0x10000 : { *(.text*) } :t }')
        for reference in [True, False]:
            result, _ = self.link('ld.lld', [obj], ['--gc-sections', '-T', script], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'alias', result.stderr)

    def test_retained_demand_and_assignment_edits_match_fresh(self):
        for declaration, demanded in [
                ('PROVIDE(alias = f); alias = 42;', False),
                ('PROVIDE(alias = f); alias = 42;', True),
                ('PROVIDE(alias = f); alias = g;', False),
                ('PROVIDE(alias = f); PROVIDE(alias = g); alias = 42;', True),
                ('PROVIDE(alias = f); alias = 42;', False)]:
            obj = self.object('alias' if demanded else '')
            script = self.script(declaration)
            flags = ['--gc-sections', '-T', script]
            image, _ = self.compare('ld.lld', [obj], flags)
            candidate_names = self.names(image)
            result, oracle = self.link('ld.lld', [obj], flags, reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(candidate_names, self.names(oracle))

    def test_partial_assignment_selection_and_final_gc(self):
        for demanded in [False, True]:
            for declaration in ['PROVIDE(alias = f); alias = 42;',
                                'alias = 42; PROVIDE(alias = f);']:
                obj = self.object('alias' if demanded else '')
                script = self.script(declaration)
                names = []
                for reference in [True, False]:
                    result, partial = self.link('ld.lld', [obj], ['-r', '-T', script],
                                                 output='partial.o', reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    result, image = self.link('ld.lld', [partial], ['--gc-sections', '-e', '_start'],
                                              reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    names.append(self.names(image))
                self.assertEqual(*names)


if __name__ == '__main__':
    program = unittest.main(exit=False)
    success = program.result.wasSuccessful()
    if args.report:
        report = {'binary': str(Audit.binary),
                  'binary_sha256': hashlib.sha256(Audit.binary.read_bytes()).hexdigest(),
                  'methods': program.result.testsRun, 'success': success, 'links': LINKS}
        args.report.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(report, indent=2) + '\n').encode()
        args.report.write_bytes(gzip.compress(data, mtime=0) if args.report.suffix == '.gz' else data)
    raise SystemExit(0 if success else 1)
