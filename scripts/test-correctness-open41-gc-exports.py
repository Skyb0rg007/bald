#!/usr/bin/env python3
"""F1267: GNU selective-export GC roots follow actual dynamic output presence."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')
Audit.binary = Path(sys.argv.pop(1)).resolve()


class ExportGc(Audit):
    machine = []

    def link(self, flavor, objects, flags=(), **kwargs):
        return super().link(flavor, objects, [*self.machine, *flags], **kwargs)

    def fixture(self, bits, needed=False, common=False, hidden=False):
        self.machine = ['-m', 'elf_i386'] if bits == 32 else []
        target = 'x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu'
        exit_code = 'mov $60,%eax; mov $7,%edi; syscall' if bits == 64 else 'mov $1,%eax; mov $7,%ebx; int $0x80'
        entry = self.obj('entry' + str(bits), '.text\n.globl _start\n_start: ' +
                         ('call imported@PLT; ' if needed else '') + exit_code +
                         '\n.section .note.GNU-stack,"",@progbits\n', target=target)
        declaration = '.comm gc,8,8\n' if common else '.section .data.gc,"aw"\n.globl gc\n.type gc,@object\ngc: .quad 17\n'
        export = self.obj('export' + str(bits), ('.hidden gc\n' if hidden else '') + declaration, target=target)
        return entry, export

    def reference(self, flavor, objects, flags):
        result, path = self.link(flavor, objects, flags, reference=True, output='reference')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        image = Elf(path)
        facts = ('gc' in image.symbols(), 'gc' in image.symbols(True), '.dynamic' in image.sections,
                 image.section_bytes(image.sections['.interp']) if '.interp' in image.sections else None,
                 sum(segment[0] == 3 for segment in image.segments))
        return facts

    def verify(self, flavor, objects, flags, expected, executable=True):
        result, path = self.link(flavor, objects, flags)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        image = Elf(path)
        actual = ('gc' in image.symbols(), 'gc' in image.symbols(True), '.dynamic' in image.sections,
                  image.section_bytes(image.sections['.interp']) if '.interp' in image.sections else None,
                  sum(segment[0] == 3 for segment in image.segments))
        self.assertEqual(actual, expected, (flavor, flags))
        if executable:
            self.assertEqual(self.tool([path]).returncode, 7)
        self.compare(flavor, objects, flags)
        _, route = self.compare(flavor, objects, flags)
        self.assertIn('null-link:', route)

    def test_f1267_dynamic_export_roots_follow_loader_metadata(self):
        for bits in [32, 64]:
            entry, export = self.fixture(bits)
            target = 'x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu'
            provider = self.obj('provider' + str(bits), '.text\n.globl imported\n.type imported,@function\nimported: ret\n', target=target)
            empty = self.obj('empty' + str(bits), '.text\nnop\n', target=target)
            libraries = {}
            for name, obj in [('provider', provider), ('empty', empty)]:
                result, library = self.link('bald', [obj], ['-shared', '-soname', 'lib' + name + '.so'], reference=True, output='lib' + name + '.so')
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                libraries[name] = library
            listing = self.root / 'exports.list'
            listing.write_text('{ gc; };')
            selectors = [['--export-dynamic-symbol=gc'], ['--export-dynamic-symbol=gc*'],
                         ['--dynamic-list=' + str(listing)], ['-E'], ['--gc-keep-exported']]
            interp = '/lib64/ld-linux-x86-64.so.2' if bits == 64 else '/lib/ld-linux.so.2'
            cases = [([], []), (['-static'], []), (['-dynamic-linker', interp], []),
                     (['--no-dynamic-linker'], []), (['-static', '--no-dynamic-linker'], []),
                     (['-pie'], []), (['-shared'], []), ([], [libraries['empty']]),
                     (['--as-needed'], [libraries['empty']]), (['--as-needed'], [libraries['provider']])]
            for common in [False, True]:
                for flags, dsos in cases:
                    needed = dsos == [libraries['provider']]
                    entry, export = self.fixture(bits, needed=needed, common=common)
                    for selector in selectors:
                        for flavor in ['bald', 'ld.lld']:
                            if flavor == 'ld.lld' and selector == ['--gc-keep-exported']:
                                continue
                            options = ['--gc-sections', '-e', '_start', *flags, *selector,
                                       '-rpath', str(self.root)]
                            expected = self.reference(flavor, [entry, export, *dsos], options)
                            if not REFERENCE_ONLY:
                                self.verify(flavor, [entry, export, *dsos], options, expected,
                                            executable=flags != ['-shared'])
            # Hidden symbols stay unexported; explicit -u and --gc-keep-exported
            # retain their independent policies, including in static outputs.
            for hidden in [False, True]:
                entry, export = self.fixture(bits, hidden=hidden)
                for flags in [['--export-dynamic-symbol=gc'], ['--export-dynamic-symbol=gc', '-u', 'gc'],
                              ['--export-dynamic-symbol=gc', '--gc-keep-exported']]:
                    options = ['--gc-sections', '-e', '_start', *flags]
                    expected = self.reference('bald', [entry, export], options)
                    if not REFERENCE_ONLY:
                        self.verify('bald', [entry, export], options, expected)
            # Relocatable outputs have no dynamic export roots. Explicit GNU
            # --gc-keep-exported remains independent of loader metadata.
            entry, export = self.fixture(bits)
            for flavor in ['bald', 'ld.lld']:
                for selector in selectors:
                    if flavor == 'ld.lld' and selector in [['-E'], ['--gc-keep-exported']]:
                        continue
                    flags = ['-r', '--gc-sections', '-u', '_start', *selector]
                    expected = self.reference(flavor, [entry, export], flags)
                    self.assertEqual(expected[0], selector == ['--gc-keep-exported'])
                    if not REFERENCE_ONLY:
                        self.verify(flavor, [entry, export], flags, expected, executable=False)
            if not REFERENCE_ONLY:
                # The same retained output must follow changes in dependency
                # presence, then return through a real null link after each edit.
                entry, export = self.fixture(bits)
                for dsos in [[], [libraries['empty']], [], [libraries['empty']]]:
                    flags = ['--gc-sections', '--export-dynamic-symbol=gc', '-e', '_start', '-rpath', str(self.root)]
                    self.verify('bald', [entry, export, *dsos], flags,
                                self.reference('bald', [entry, export, *dsos], flags))


if __name__ == '__main__':
    unittest.main()
