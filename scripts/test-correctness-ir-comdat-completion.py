#!/usr/bin/env python3
"""F39: preserve pre-codegen COMDAT ownership when every IR member disappears."""
import itertools
import os
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf
from script_support import require_gnu_ld, require_linux_x86_64


class IrGroups(Audit):
    def setUp(self):
        require_linux_x86_64(self)
        require_gnu_ld(self)
        super().setUp()
        self.entry = self.obj('entry', '.text\n.globl _start\n_start:mov foo(%rip),%edi;mov $60,%eax;syscall\n')
        self.plugin = Path(self.checked([os.environ.get('LLVM_CONFIG', 'llvm-config'), '--libdir']).decode().strip()) / 'LLVMgold.so'

    def inputs(self, key, kind='u', hidden=False, thin=False):
        (self.root / 'ir.ll').write_text(
            'target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"\n'
            'target triple = "x86_64-unknown-linux-gnu"\n'
            f'${key} = comdat any\n@foo = linkonce_odr {"hidden " if hidden else ""}global i32 31, comdat(${key}), align 4\n'
            '@irmarker = global i32 91\n')
        if thin:
            self.checked(['opt', '-module-summary', self.root / 'ir.ll', '-o', self.root / 'ir.o'])
        else:
            self.checked(['llvm-as', self.root / 'ir.ll', '-o', self.root / 'ir.o'])
        native = self.obj('native', f'.section .data.foo,"awG",@progbits,{key},comdat\n'
                          f'.globl foo\n.type foo,@{"gnu_unique_object" if kind == "u" else "object"}\n'
                          f'{".weak foo" if kind == "w" else ""}\nfoo:.long 32\n.size foo,4\n'
                          '.data\n.globl nativemarker\nnativemarker:.long 92\n')
        tail = self.obj('tail', '.data\n.globl foo\n.type foo,@object\nfoo:.long 33\n.size foo,4\n')
        return self.root / 'ir.o', native, tail

    def observe(self, image):
        symbols = Elf(image).symbols()
        foo = symbols['foo']
        self.assertEqual(foo[1], 4)
        value = int.from_bytes(Elf(image).bytes_at(foo[0], 4), 'little')
        self.assertEqual(self.tool([image]).returncode, value)
        self.assertIn('irmarker', symbols)
        self.assertIn('nativemarker', symbols)
        self.assertEqual(foo[2], 1)
        return value, foo[5], foo[2], foo[3]

    def test_orders_bindings_archives_and_removed_owner(self):
        for key, kind, reverse, tail, archive, thin, hidden, flavor in itertools.product(
                ['foo', 'sig'], ['u', 'w', 'g'], [False, True], [False, True],
                [False, True], [False, True], [False, True], ['bald', 'ld.lld']):
            with self.subTest(key=key, kind=kind, reverse=reverse, tail=tail,
                              archive=archive, thin=thin, hidden=hidden, flavor=flavor):
                ir, native, strong = self.inputs(key, kind, hidden, thin)
                objects = [native, ir] if reverse else [ir, native]
                if archive:
                    for index, obj in enumerate(objects):
                        library = self.root / f'lib{index}.a'
                        library.unlink(missing_ok=True)
                        self.checked(['llvm-ar', 'rcs', library, obj])
                        objects[index] = library
                flags = ['-u', 'irmarker', '-u', 'nativemarker']
                if tail:
                    objects.append(strong)
                for muldefs in [False, True]:
                    options = [*flags, *(['--allow-multiple-definition'] if muldefs else [])]
                    results = []
                    gnu_reference = flavor == 'bald'
                    for reference in [True, False]:
                        result, image = self.link(flavor, [self.entry, *objects],
                                                  [*options, *(['-plugin', self.plugin]
                                                   if reference and flavor == 'bald' else [])],
                                                  reference=reference)
                        if reference and flavor == 'ld.lld' and kind == 'g' and not reverse and result.returncode:
                            # LLD preempts the winning IR before discarding the
                            # native GLOBAL group. GNU supports this contract.
                            self.assertIn(b'foo', result.stderr)
                            self.assertTrue(b'discarded section' in result.stderr or b'duplicate symbol' in result.stderr)
                            gnu_reference = True
                            result, image = self.link('bald', [self.entry, *objects],
                                                      [*options, '-plugin', self.plugin], reference=True)
                        if result.returncode == 0:
                            self.assertNotIn('sig', Elf(image).symbols())
                            self.assertNotIn('other', Elf(image).symbols())
                        results.append((result.returncode == 0,
                                        self.observe(image) if result.returncode == 0 else None))
                        self.assertNotIn(b'panicked', result.stderr)
                    if (gnu_reference and all(row[0] for row in results)
                            and results[0][1][1] == 2 and results[1][1][1:] == (2, 1, 0)):
                        # Existing GNU-personality policy: Bald localizes final
                        # hidden definitions; GNU retains their input binding.
                        self.assertIn(results[0][1][-1], [1, 2, 10])
                        candidate = list(results[1][1])
                        candidate[-1] = results[0][1][-1]
                        results[1] = (True, tuple(candidate))
                    self.assertEqual(results[0], results[1])

    def test_ir_group_members_and_ordinary_weak_fast_path(self):
        entry = self.obj('both', '.text\n.globl _start\n_start:mov foo(%rip),%edi;add bar(%rip),%edi;mov $60,%eax;syscall\n')
        for same, strong, reverse, flavor in itertools.product([False, True], [False, True],
                                                              [False, True], ['bald', 'ld.lld']):
            objects = []
            for index, name in enumerate(['foo', 'bar']):
                key = 'group' if same else name
                path = self.root / (name + '.ll')
                path.write_text('target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"\n'
                    'target triple = "x86_64-unknown-linux-gnu"\n'
                    f'${key} = comdat any\n@{name} = {"" if strong else "linkonce_odr "}global i32 {31+index}, comdat(${key}), align 4\n')
                obj = path.with_suffix('.o')
                self.checked(['llvm-as', path, '-o', obj])
                objects.append(obj)
            if reverse:
                objects.reverse()
            outcomes = []
            for reference in [True, False]:
                result, image = self.link(flavor, [entry, *objects],
                    ['-plugin', self.plugin] if reference and flavor == 'bald' else [], reference=reference)
                success = result.returncode == 0
                outcomes.append((success, self.tool([image]).returncode if success else None))
            self.assertEqual(*outcomes, (same, strong, reverse, flavor))
            self.assertEqual(outcomes[1], (False, None) if same and flavor == 'bald' else (True, 63))

    def test_unused_native_copy_preserves_prevailing_ir_definition(self):
        entry = self.obj('unused', '.text\n.globl _start\n_start:mov $42,%edi;mov $60,%eax;syscall\n')
        for key, kind, reverse, archive, export, flavor in itertools.product(
                ['foo', 'sig'], ['u', 'w'], [False, True], [False, True], [False, True], ['bald', 'ld.lld']):
            ir, native, _ = self.inputs(key, kind)
            flags = ['--export-dynamic'] if export else []
            if archive:
                library = self.root / 'unused.a'
                library.unlink(missing_ok=True)
                self.checked(['llvm-ar', 'rcs', library, native])
                native = library
                flags += ['-u', 'nativemarker']
            objects = [native, ir] if reverse else [ir, native]
            outcomes = []
            for reference in [True, False]:
                result, image = self.link(flavor, [entry, *objects],
                    [*flags, *(['-plugin', self.plugin] if reference and flavor == 'bald' else [])],
                    reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.tool([image]).returncode, 42)
                elf = Elf(image)
                symbol = elf.symbols()['foo']
                payload = int.from_bytes(elf.bytes_at(symbol[0], 4), 'little')
                outcomes.append((symbol[1:4], symbol[5], payload))
                self.assertEqual(payload, 32 if reverse else 31)
            self.assertEqual(*outcomes, (key, kind, reverse, archive, export, flavor))

    def test_distinct_ir_keys_do_not_waive_strong_duplicates(self):
        for same, native, reverse, flavor in itertools.product([False, True], [False, True],
                                                              [False, True], ['bald', 'ld.lld']):
            ir, _, _ = self.inputs('sig0')
            text = (self.root / 'ir.ll').read_text().replace('linkonce_odr ', '')
            text = text.replace('@irmarker = global i32 91', '')
            (self.root / 'ir.ll').write_text(text)
            self.checked(['llvm-as', self.root / 'ir.ll', '-o', ir])
            key = 'sig0' if same else 'sig1'
            if native:
                other = self.obj('other', f'.section .data.foo,"awG",@progbits,{key},comdat\n'
                                 '.globl foo\n.type foo,@object\nfoo:.long 32\n.size foo,4\n')
            else:
                (self.root / 'other.ll').write_text(text.replace('$sig0', '$' + key).replace('i32 31', 'i32 32'))
                other = self.root / 'other.o'
                self.checked(['llvm-as', self.root / 'other.ll', '-o', other])
            objects = [other, ir] if reverse else [ir, other]
            for muldefs in [False, True]:
                options = ['--allow-multiple-definition'] if muldefs else []
                outcomes = []
                for reference in [True, False]:
                    result, image = self.link(flavor, [self.entry, *objects],
                        [*options, *(['-plugin', self.plugin] if reference and flavor == 'bald' else [])],
                        reference=reference)
                    success = result.returncode == 0
                    outcomes.append((success, self.tool([image]).returncode if success else None))
                    if not success:
                        self.assertIn(b'foo', result.stderr)
                self.assertEqual(*outcomes, (same, native, reverse, flavor, muldefs))

    def test_partial_and_retained_owner_edits(self):
        for flavor, key, tail in itertools.product(['bald', 'ld.lld'], ['foo', 'sig'], [False, True]):
            ir, native, strong = self.inputs(key)
            objects = [self.entry, ir, native, *([strong] if tail else [])]
            flags = ['-u', 'irmarker', '-u', 'nativemarker']
            for reference in [True, False]:
                plugins = ['-plugin', self.plugin] if reference and flavor == 'bald' else []
                result, first = self.link(flavor, objects, ['-r', *flags, *plugins],
                                          output='first.o', reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                result, second = self.link(flavor, [first], ['-r'], output='second.o')
                self.assertEqual(result.returncode, 0, result.stderr)
                for consumer in [True, False]:
                    result, image = self.link(flavor, [second], reference=consumer)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.observe(image)[0], 33 if tail else 31)
            for changed in [key, 'other', key]:
                ir, native, strong = self.inputs(changed)
                # Change only the native key to alternate winning-group eligibility.
                native = self.obj('native', f'.section .data.foo,"awG",@progbits,{key},comdat\n'
                                  '.globl foo\n.type foo,@gnu_unique_object\nfoo:.long 32\n.size foo,4\n'
                                  '.data\n.globl nativemarker\nnativemarker:.long 92\n')
                objects = [self.entry, ir, native, *([strong] if tail else [])]
                reference, reference_image = self.link(flavor, objects,
                    [*flags, *(['-plugin', self.plugin] if flavor == 'bald' else [])],
                    output='reference', reference=True)
                success = reference.returncode == 0
                expected = self.observe(reference_image) if success else None
                image, _ = self.compare(flavor, objects, flags, success=success)
                if success:
                    self.assertEqual(self.observe(image), expected)


if __name__ == '__main__':
    IrGroups.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
