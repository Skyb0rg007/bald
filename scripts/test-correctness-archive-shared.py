#!/usr/bin/env python3
"""GNU dynamic archive members, lazy selection, runtime and cache controls."""
import argparse
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--binary', type=Path, required=True)
args, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


class Shared(Audit):
    binary = args.binary.resolve()

    def setUp(self):
        super().setUp()
        self.h = self.obj('h', '.globl h\n.type h,@function\nh: mov $42,%eax; ret\n')
        self.g = self.obj('g', '.globl g\ng: ret\n')
        self.z = self.obj('z', '.globl z\nz: jmp h@PLT\n')
        self.checked(['ld', '-shared', self.h, '-soname', 'libhs.so', '-o', 'libhs.so'])
        self.checked(['ar', 'rcs', 'mixed.a', self.g, 'libhs.so'])
        self.checked(['ar', 'rcsT', 'thin.a', self.g, 'libhs.so'])

    def needed(self, image):
        return re.findall(rb'\(NEEDED\).*\[(.*?)\]', self.checked(['readelf', '-d', image]))

    def test_selected_unused_whole_and_weak(self):
        weak = self.obj('weak', '.weak h\n.data\n.quad h\n')
        for archive in ['mixed.a', 'thin.a']:
            for prefix, objects, want in [([], [self.z], True), ([], [self.g], False),
                                           ([], [weak], False), (['--whole-archive'], [], True),
                                           (['--as-needed', '--whole-archive'], [], True)]:
                for reference in [True, False]:
                    result, image = self.link('bald', [*objects, *prefix, archive], ['-shared'], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(b'libhs.so' in self.needed(image), want, (archive, prefix, reference))

    def test_static_mode_rejects_only_selected_members(self):
        for archive in ['mixed.a', 'thin.a']:
            for selected, objects in [(False, [self.g]), (True, [self.z])]:
                for reference in [True, False]:
                    result, image = self.link('bald', [*objects, archive], ['-static', '-e', 'z' if selected else 'g'], reference=reference)
                    self.assertEqual(result.returncode == 0, not selected, result.stderr)
                    if selected:
                        self.assertIn(b'static link of dynamic object', result.stderr)

    def test_partial_links_ignore_unused_dynamic_members(self):
        for selected, objects in [(False, [self.g]), (True, [self.z])]:
            for reference in [True, False]:
                result, image = self.link('bald', [*objects, 'mixed.a'], ['-r'], reference=reference)
                self.assertEqual(result.returncode == 0, not selected, result.stderr)
                if not selected:
                    self.assertNotRegex(self.checked(['nm', image]), rb'\bh$')

    def test_soname_fallback(self):
        self.checked(['ld', '-shared', self.h, '-o', 'plain.so'])
        self.checked(['ar', 'rcs', 'plain.a', 'plain.so'])
        for reference in [True, False]:
            result, image = self.link('bald', [self.z, 'plain.a'], ['-shared'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.needed(image), [b'plain.so'])

    def test_static_search_mode_in_shared_output(self):
        for reference in [True, False]:
            result, image = self.link('bald', [self.z, 'mixed.a'], ['-shared', '-static'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'libhs.so', self.needed(image))

    def test_command_line_roots_and_shared_library_references(self):
        ref = self.obj('ref', '.globl ref\nref: jmp h@PLT\n')
        self.checked(['ld', '-shared', ref, '-soname', 'libref.so', '-o', 'libref.so'])
        for objects, flags in [(['mixed.a'], ['-u', 'h']),
                               (['mixed.a'], ['--require-defined=h']),
                               (['libref.so', 'mixed.a'], []),
                               (['--start-group', 'mixed.a', 'libref.so', '--end-group'], [])]:
            outputs = []
            for reference in [True, False]:
                result, image = self.link('bald', objects, ['-shared', *flags], reference=reference)
                outputs.append((result.returncode == 0, self.needed(image) if not result.returncode else []))
            self.assertEqual(*outputs, (objects, flags))

    def test_archive_local_fixpoint(self):
        caller = self.obj('caller', '.globl caller\ncaller: jmp h@PLT\n')
        for name, members in [('rescan.a', ['libhs.so', caller]), ('forward.a', [caller, 'libhs.so'])]:
            self.checked(['ar', 'rcs', name, *members])
            for reference in [True, False]:
                result, image = self.link('bald', [name], ['-shared', '-u', 'caller'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.needed(image), [b'libhs.so'])

    def test_rooted_shared_member_extracts_its_dependencies(self):
        dynamic = self.obj('dynamic', '.globl h\n.type h,@function\nh: jmp dependency@PLT\n')
        dep = self.obj('dependency', '.globl dependency\n.type dependency,@function\ndependency: mov $42,%eax;ret\n')
        self.checked(['ld', '-shared', dynamic, '-soname', 'libhs.so', '-o', 'dependent.so'])
        self.checked(['ar', 'rcs', 'dependencies.a', 'dependent.so', dep])
        for reference in [True, False]:
            result, image = self.link('bald', ['dependencies.a'], ['-shared', '-u', 'h'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.needed(image), [b'libhs.so'])
            self.assertRegex(self.checked(['nm', '-D', image]), rb' T dependency\b')
        self.checked(['ar', 'rcs', 'regular.a', self.h])
        for objects in [[self.h, 'dependencies.a'], ['regular.a', 'dependencies.a'],
                        ['libhs.so', 'dependencies.a'], ['dependencies.a', self.h]]:
            results = []
            for reference in [True, False]:
                result, image = self.link('bald', objects, ['-shared', '-u', 'h'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                results.append((self.needed(image), bool(re.search(rb' T dependency\b', self.checked(['nm', '-D', image])))))
            self.assertEqual(*results, objects)

    def test_archive_member_order_and_regular_competitors(self):
        static = self.obj('static', '.globl h\n.type h,@function\nh: mov $7,%eax; ret\n')
        for name, members in [('dynamic-first.a', ['libhs.so', static]),
                              ('static-first.a', [static, 'libhs.so'])]:
            self.checked(['ar', 'rcs', name, *members])
            for objects in [[self.z, name], [self.z, name, static], [static, self.z, name]]:
                outputs = []
                for reference in [True, False]:
                    result, image = self.link('bald', objects, ['-shared'], reference=reference)
                    outputs.append((result.returncode == 0, self.needed(image) if not result.returncode else []))
                self.assertEqual(*outputs, objects)

    def test_runtime_and_edited_archive_null_replay(self):
        entry = self.obj('start', '.globl _start\n_start: call h@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        flags = ['--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', str(self.root)]
        for reference in [True, False]:
            result, image = self.link('bald', [entry, 'mixed.a'], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.tool([image]).returncode, 42)
        for value in [42, 42, 76, 76]:
            if value != 42:
                changed = self.obj('h', f'.globl h\n.type h,@function\nh: mov ${value},%eax; ret\n')
                self.checked(['ld', '-shared', changed, '-soname', 'libhs.so', '-o', 'libhs.so'])
                self.checked(['ar', 'rcs', 'mixed.a', self.g, 'libhs.so'])
            image, stderr = self.compare('bald', [entry, 'mixed.a'], flags)
            self.assertEqual(self.tool([image]).returncode, value)
        self.assertIn('null-link:', stderr)

    def test_lld_still_warns_and_skips(self):
        for whole in [[], ['--whole-archive']]:
            result, image = self.link('ld.lld', [self.z, *whole, 'mixed.a'], ['-shared'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'neither ET_REL nor LLVM bitcode', result.stderr)
            self.assertNotIn(b'libhs.so', self.needed(image))


if __name__ == '__main__':
    unittest.main()
