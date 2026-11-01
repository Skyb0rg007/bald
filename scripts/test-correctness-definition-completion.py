#!/usr/bin/env python3
"""F39/F46 provider histories: independent symbols, payloads and native execution."""
import itertools
import os
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf
from reference_lld import reference_lld
from script_support import require_gnu_ld, require_linux_x86_64


class Definitions(Audit):
    def setUp(self):
        require_linux_x86_64(self)
        require_gnu_ld(self)
        super().setUp()
        self.plugin = Path(self.checked([os.environ.get('LLVM_CONFIG', 'llvm-config'), '--libdir']).decode().strip()) / 'LLVMgold.so'
        self.entry = self.obj('entry', '.text\n.globl _start\n_start:\n'
                              'lea foo(%rip),%rdi; cmp $4096,%rdi; jb 1f\n'
                              'mov (%rdi),%edi\n1: mov $60,%eax; syscall\n')

    def provider(self, kind, index, hidden=False, group=False):
        if kind.startswith('a'):
            body = f'.globl foo\n.set foo,{int(kind[1:])}\n.type foo,@object\n.size foo,4\n'
        elif kind == 'c':
            body = f'.comm foo,{8 + index * 4},{8 << index}\n'
        else:
            section = '.section .data.foo,"awG",@progbits,group,comdat' if group else '.data'
            body = f'{section}\n.globl foo\n.type foo,@object\nfoo: .long {30 + index}\n.size foo,4\n'
            if kind == 'w':
                body += '.weak foo\n'
            if kind == 'u':
                body += '.type foo,@gnu_unique_object\n'
        if hidden:
            body += '.hidden foo\n'
        body += f'.data\n.globl marker{index}\nmarker{index}: .byte {index}\n'
        return self.obj(f'p{index}', body)

    def observe(self, image):
        e = Elf(image)
        address, size, kind, binding, section, visibility = e.symbols()['foo']
        payload = address if section == 0xfff1 else (0 if e.headers[section][1] == 8
                                                    else int.from_bytes(e.bytes_at(address, 4), 'little'))
        self.assertEqual(self.tool([image]).returncode, payload & 255)
        return size, kind, binding, visibility, section == 0xfff1, payload

    def differential(self, flavor, objects, flags=(), plugins=(), gnu_comdat_extension=False):
        results = []
        unsupported_group = False
        for reference in [True, False]:
            result, image = self.link(flavor, objects, [*flags, *(plugins if reference else [])],
                                      reference=reference)
            self.assertNotIn(b'panicked', result.stderr)
            unsupported_group |= reference and b'Mixing groups with STB_WEAK and STB_GLOBAL' in result.stderr
            if reference and gnu_comdat_extension:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'foo', result.stderr)
                unsupported_group = True
            results.append((result.returncode == 0, self.observe(image) if result.returncode == 0 else None))
        if unsupported_group:
            # LLD explicitly refuses mixed-binding COMDAT groups. Bald supports
            # this GNU extension; check its selected payload against GNU as well.
            self.assertTrue(results[1][0], result.stderr.decode(errors="replace"))
            fallback = plugins or ['-plugin', self.plugin]
            result, image = self.link('bald', objects, [*flags, *fallback], reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = self.observe(image)
            self.assertEqual(results[1][1][0:2], expected[0:2])
            self.assertEqual(results[1][1][-2:], expected[-2:])
            self.assertEqual(results[1][1][3], expected[3])
            return results[1]
        # GNU final executables retain hidden binding; Bald localizes it.
        if (flavor == 'bald' and all(r[0] for r in results)
                and results[0][1][3] == 2 and results[1][1][2:4] == (0, 2)):
            result = list(results[1][1])
            result[2] = results[0][1][2]
            results[1] = (True, tuple(result))
        self.assertEqual(*results, (flavor, objects, flags))
        return results[1]

    def test_f39_absolute_histories(self):
        # Include equal zero/nonzero ABS, unequal ABS and representation changes.
        histories = list(itertools.product(['a0', 'a17', 'a19'], repeat=3))
        histories += [p for a in ['a0', 'a17'] for pair in itertools.product('wguc', repeat=2)
                      for p in set(itertools.permutations((a, *pair)))]
        for history in histories:
            objects = [self.entry, *(self.provider(k, i) for i, k in enumerate(history))]
            for flavor, muldefs in itertools.product(['bald', 'ld.lld'], [False, True]):
                with self.subTest(history=history, flavor=flavor, muldefs=muldefs):
                    self.differential(flavor, objects, ['--allow-multiple-definition'] if muldefs else [])

    def test_f39_archive_comdat_and_partial_routes(self):
        histories = [('w', 'c', 'u'), ('w', 'u', 'g'), ('u', 'w', 'c'),
                     ('g', 'u', 'w'), ('a17', 'a17', 'w'), ('c', 'w', 'g')]
        for group, history, flavor in itertools.product([False, True], histories, ['bald', 'ld.lld']):
            providers = [self.provider(kind, i, hidden=i == 1, group=group)
                         for i, kind in enumerate(history)]
            for i, provider in enumerate(providers):
                archive = self.root / f'lib{i}.a'
                archive.unlink(missing_ok=True)
                self.checked(['llvm-ar', 'rcs', archive, provider])
            roots = [f'--undefined=marker{i}' for i in range(3)]
            for archives, muldefs in itertools.product([False, True], repeat=2):
                objects = [self.entry, *([self.root / f'lib{i}.a' for i in range(3)] if archives else providers)]
                flags = [*roots, *(['--allow-multiple-definition'] if muldefs else [])]
                with self.subTest(group=group, history=history, flavor=flavor, archives=archives, muldefs=muldefs):
                    self.differential(flavor, objects, flags)
                    for producer in [True, False]:
                        first, partial = self.link(flavor, objects, ['-r', *flags], output='partial.o', reference=producer)
                        if first.returncode:
                            # A rejected partial history must also be rejected by the other producer.
                            other, _ = self.link(flavor, objects, ['-r', *flags], output='other.o', reference=not producer)
                            if b'Mixing groups with STB_WEAK and STB_GLOBAL' not in first.stderr:
                                self.assertNotEqual(other.returncode, 0)
                            continue
                        second, partial2 = self.link(flavor, [partial], ['-r'], output='partial2.o', reference=not producer)
                        if b'Mixing groups with STB_WEAK and STB_GLOBAL' in second.stderr:
                            second, partial2 = self.link(flavor, [partial], ['-r'], output='partial2.o')
                        self.assertEqual(second.returncode, 0, second.stderr)
                        self.differential(flavor, [partial2], flags)

    def test_f39_archive_extraction_order_preserves_displaced_unique_history(self):
        unique = self.provider('u', 0)
        weak = self.obj('p1', '.data\n.weak foo\n.type foo,@object\nfoo: .long 31\n.size foo,4\n'
                        '.globl marker1\nmarker1: .quad marker0\n')
        tail = self.provider('g', 2)
        for index, obj in enumerate([unique, weak]):
            self.checked(['llvm-ar', 'rcs', self.root / f'archive{index}.a', obj])
        for flavor in ['bald', 'ld.lld']:
            objects = [self.entry, '--start-group', self.root / 'archive0.a',
                       self.root / 'archive1.a', '--end-group']
            self.differential(flavor, objects, ['--undefined=marker1'])
            self.differential(flavor, [*objects, tail], ['--undefined=marker1'])
            self.differential(flavor, [*objects, tail], ['--undefined=marker1', '--allow-multiple-definition'])
            for reference in [True, False]:
                result, _ = self.link(flavor, [*objects, tail], ['--undefined=marker1'], reference=reference)
                self.assertNotEqual(result.returncode, 0)
                for label in [b'foo', b'p0.o', b'p2.o']:
                    self.assertIn(label, result.stderr)

    def test_f39_serialized_binding_order_visibility_edits(self):
        for flavor in ['bald', 'ld.lld']:
            for history, hidden, muldefs, workers in [
                (('w', 'c', 'u'), False, False, 1), (('w', 'u', 'g'), True, True, 4),
                (('w', 'u', 'g'), True, False, 4),
                (('u', 'c', 'w'), False, False, 4), (('w', 'c', 'u'), False, False, 1)]:
                objects = [self.entry, *(self.provider(kind, i, hidden=hidden and i == 1)
                                        for i, kind in enumerate(history))]
                flags = [f'--threads={workers}', *(['--allow-multiple-definition'] if muldefs else [])]
                accepted = history != ('w', 'u', 'g') or muldefs
                image, _ = self.compare(flavor, objects, flags, success=accepted)
                if accepted:
                    self.observe(image)
                self.compare(flavor, objects, flags, success=accepted)

    def test_f39_duplicate_diagnostics_name_the_losing_unique(self):
        objects = [self.entry, *(self.provider(kind, i) for i, kind in enumerate('wug'))]
        padding = self.obj('padding', '.text\n')
        extras = []
        for i in range(257):
            path = self.root / f'padding{i}.o'
            path.write_bytes(padding.read_bytes())
            extras.append(path)
        for archives, overflow in itertools.product([False, True], repeat=2):
            inputs = list(objects)
            if archives:
                for i in range(3):
                    archive = self.root / f'provider{i}.a'
                    archive.unlink(missing_ok=True)
                    self.checked(['llvm-ar', 'rcs', archive, objects[i + 1]])
                    inputs[i + 1] = archive
            if overflow:
                inputs = [*extras, *inputs]
            for reference in [True, False]:
                result, _ = self.link('ld.lld', inputs, [f'--undefined=marker{i}' for i in range(3)],
                                      reference=reference)
                self.assertNotEqual(result.returncode, 0)
                for label in [b'foo', b'p1.o', b'p2.o']:
                    self.assertIn(label, result.stderr)

    def test_f39_discarded_native_comdat_cannot_preempt_ir(self):
        winner = self.obj('winning', '.section .text.winning,"axG",@progbits,sig,comdat\n'
                          '.globl winning\nwinning: ret\n')
        plugin = self.plugin
        (self.root / 'ir.c').write_text('int foo=31;')
        self.checked(['clang', '-flto', '-O0', '-c', self.root / 'ir.c', '-o', self.root / 'ir.o'])
        for kind, archives, reverse, flavor, muldefs in itertools.product('uwg', [False, True],
                [False, True], ['bald', 'ld.lld'], [False, True]):
            loser = self.obj('losing', '.section .data.losing,"awG",@progbits,sig,comdat\n'
                '.globl foo\n.type foo,@object\nfoo:.long 32\n.size foo,4\n'
                + ('.weak foo\n' if kind == 'w' else '.type foo,@gnu_unique_object\n' if kind == 'u' else '')
                + '.data\n.globl losing_marker\nlosing_marker:.byte 1\n')
            native = [loser, winner] if reverse else [winner, loser]
            if archives:
                for i, obj in enumerate(native):
                    archive = self.root / f'group{i}.a'
                    archive.unlink(missing_ok=True)
                    self.checked(['llvm-ar', 'rcs', archive, obj])
                native = [self.root / f'group{i}.a' for i in range(2)]
            flags = ['--undefined=winning', '--undefined=losing_marker',
                     *(['--allow-multiple-definition'] if muldefs else [])]
            with self.subTest(kind=kind, archives=archives, reverse=reverse, flavor=flavor, muldefs=muldefs):
                objects = [self.entry, *native, self.root / 'ir.o']
                # Pinned LLD still counts discarded strong native definitions
                # before its LTO handshake, or removes the IR copy and later
                # reports this ODR group unsupported. GNU's complete filtering
                # is the explicit Bald extension for this exact case.
                outcome = self.differential(flavor, objects, flags,
                    ['-plugin', plugin] if flavor == 'bald' else [],
                    gnu_comdat_extension=kind == 'g' and not reverse and flavor == 'ld.lld')
                if not reverse:
                    self.assertTrue(outcome[0])
                    self.assertEqual(outcome[1][-1], 31)

    def test_f39_all_equal_offset_unique_weak_ir_permutations_before_strong(self):
        # Equal input offsets must never substitute for provider identity. Each
        # prefix order is followed by the same strong definition, whose hidden
        # metadata and payload are distinct from all provisional providers.
        plugin = self.plugin
        for thin, hidden in itertools.product([False, True], repeat=2):
            (self.root / 'permutation-ir.c').write_text(
                '__attribute__((weak)) '
                + ('__attribute__((visibility("hidden"))) ' if hidden else '')
                + 'int foo=42;')
            ir = self.root / 'permutation-ir.o'
            self.checked(['clang', '-flto=thin' if thin else '-flto=full', '-O0',
                          '-c', self.root / 'permutation-ir.c', '-o', ir])
            weak = self.provider('w', 0, hidden=not hidden)
            unique = self.provider('u', 1, hidden=hidden)
            strong = self.provider('g', 3, hidden=not hidden)
            for obj in [weak, unique, strong]:
                self.assertEqual(Elf(obj).symbols()['foo'][0], 0)
            for prefix, flavor, muldefs in itertools.product(
                    itertools.permutations([weak, unique, ir]),
                    ['bald', 'ld.lld'], [False, True]):
                with self.subTest(thin=thin, hidden=hidden, prefix=prefix,
                                  flavor=flavor, muldefs=muldefs):
                    flags = ['--allow-multiple-definition'] if muldefs else []
                    objects = [self.entry, *prefix, strong]
                    result = self.differential(flavor, objects, flags,
                        ['-plugin', plugin] if flavor == 'bald' else [])
                    if result[0]:
                        # Muldefs and personality select independently; compare
                        # both metadata and payload through the reference above.
                        self.assertIn(result[1][-1], [30, 31, 33, 42])
                    elif not muldefs:
                        for reference in [True, False]:
                            process, _ = self.link(flavor, objects,
                                ['-plugin', plugin] if reference and flavor == 'bald' else [],
                                reference=reference)
                            self.assertNotEqual(process.returncode, 0)
                            self.assertIn(b'foo', process.stderr)
                            self.assertIn(b'p3.o', process.stderr)

    def test_f39_ir_native_visibility_and_archive_collisions(self):
        plugin = self.plugin
        self.assertTrue(plugin.exists())
        for thin, irweak, hidden in itertools.product([False, True], repeat=3):
            (self.root / 'ir.c').write_text(('__attribute__((weak)) ' if irweak else '')
                + ('__attribute__((visibility("hidden"))) ' if hidden else '')
                + 'int foo=31; int marker1;')
            self.checked(['clang', '-flto=thin' if thin else '-flto=full', '-O0', '-c',
                          self.root / 'ir.c', '-o', self.root / 'ir.o'])
            self.checked(['clang', '-O0', '-c', self.root / 'ir.c', '-o', self.root / 'ir-native.o'])
            # All competing ELF definitions have input offset zero; distinct
            # payloads keep winner identity observable after IR reintegration.
            self.assertEqual(Elf(self.root / 'ir-native.o').symbols()['foo'][0], 0)
            native_archive = self.root / 'ir-native.a'
            native_archive.unlink(missing_ok=True)
            self.checked(['llvm-ar', 'rcs', native_archive, self.root / 'ir-native.o'])
            native = self.provider('w', 0)
            unique = self.provider('u', 2)
            strong = self.provider('g', 3)
            archive = self.root / 'ir.a'
            archive.unlink(missing_ok=True)
            self.checked(['llvm-ar', 'rcs', archive, self.root / 'ir.o'])
            for archives, reverse, muldefs, flavor in itertools.product([False, True], [False, True],
                                                                         [False, True], ['bald', 'ld.lld']):
                objects = [native, archive if archives else self.root / 'ir.o', unique]
                if reverse:
                    objects.reverse()
                objects = [self.entry, *objects, strong]
                flags = ['--undefined=marker1', *(['--allow-multiple-definition'] if muldefs else [])]
                with self.subTest(thin=thin, irweak=irweak, hidden=hidden, archives=archives,
                                  reverse=reverse, muldefs=muldefs, flavor=flavor):
                    ir_outcome = self.differential(flavor, objects, flags, ['-plugin', plugin] if flavor == 'bald' else [])
                    equivalent = [native_archive if obj == archive else self.root / 'ir-native.o'
                                  if obj == self.root / 'ir.o' else obj for obj in objects]
                    native_outcome = self.differential(flavor, equivalent, flags)
                    self.assertEqual(ir_outcome, native_outcome)


if __name__ == '__main__':
    Definitions.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
