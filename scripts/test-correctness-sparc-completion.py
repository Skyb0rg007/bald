#!/usr/bin/env python3
"""F47 addressless register metadata, collisions, hashes and retained ownership."""
import itertools
import os
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf_object
from correctness_elf_support import Elf
from reference_lld import reference_lld


class Registers(Audit):
    def setUp(self):
        super().setUp()
        self.cross = Path(os.environ.get('BALD_CORRECTNESS_CROSS',
                         'target/correctness-cross/binutils-2.44')).resolve()
        self.gnu = self.cross / 'usr/bin/sparc64-linux-gnu-ld'
        self.assembler = self.cross / 'usr/bin/sparc64-linux-gnu-as'
        self.assertTrue(self.gnu.exists(), 'fetch GNU 2.44 SPARC tools first')

    def tool(self, args, cache=False):
        import subprocess
        return subprocess.run(list(map(str, args)), cwd=self.root,
                              env=dict(os.environ, BALD_CACHE=str(self.root / 'cache') if cache else 'off',
                                       LD_LIBRARY_PATH=str(self.cross / 'usr/lib/x86_64-linux-gnu')),
                              capture_output=True, timeout=90)

    def obj(self, name, reservations=(), ordinary=None, suffix=""):
        source = ''.join(f'.register %g{register},{label or "#scratch"}\n'
                         for register, label in reservations)
        source += f'.text\n.globl {name}\n{name}: retl\nnop\n'
        if ordinary:
            source += f'.data\n.globl {ordinary}\n.type {ordinary},@object\n{ordinary}: .xword 42\n.size {ordinary},8\n'
        source += suffix
        path = self.root / (name + '.s')
        path.write_text(source)
        output = path.with_suffix('.o')
        self.checked([self.assembler, path, '-o', output])
        return output

    def gnu_link(self, objects, flags=(), output='ref'):
        image = self.root / output
        return self.tool([self.gnu, *flags, *objects, '-o', image]), image

    def records(self, image):
        e = Elf(image)
        section = e.sections['.dynsym']
        strings = e.section_bytes(e.headers[section[6]])
        symbols = []
        for at in range(section[4], section[4] + section[5], 24):
            name, info, visibility, index, value, size = struct.unpack_from('>IBBHQQ', e.data, at)
            symbols.append((e.string(strings, name), info & 15, info >> 4, visibility, index, value, size))
        tags = []
        dynamic = e.section_bytes(e.sections['.dynamic'])
        for tag, value in struct.iter_unpack('>QQ', dynamic):
            if tag == 0x70000001:
                self.assertLess(value, len(symbols))
                tags.append(value)
        self.assertEqual(len(tags), len(set(tags)))
        registers = []
        for index in tags:
            name, kind, binding, visibility, section, value, size = symbols[index]
            self.assertEqual((kind, binding, visibility, section, size), (13, 1, 0, 0, 0))
            self.assertIn(value, [2, 3, 6, 7])
            registers.append((value, name))
        self.assertEqual({i for i, s in enumerate(symbols) if s[1] == 13}, set(tags))
        if '.symtab' in e.sections:
            table = e.sections['.symtab']
            strings = e.section_bytes(e.headers[table[6]])
            static = []
            for at in range(table[4], table[4] + table[5], 24):
                name, info, visibility, section, value, size = struct.unpack_from('>IBBHQQ', e.data, at)
                if info & 15 == 13:
                    self.assertEqual((info >> 4, visibility, section, size), (1, 0, 0, 0))
                    self.assertIn(value, [2, 3, 6, 7])
                    static.append((value, e.string(strings, name)))
            self.assertEqual(sorted(static), sorted(registers))
        return sorted(registers), e, symbols

    def lookup(self, e, symbols, name, style):
        def word(data, at):
            return struct.unpack_from('>I', data, at)[0]
        data = e.section_bytes(e.sections['.hash' if style == 'sysv' else '.gnu.hash'])
        result = []
        if style == 'sysv':
            buckets, count = struct.unpack_from('>II', data)
            h = 0
            for byte in name.encode():
                h = (h << 4) + byte
                g = h & 0xf0000000
                h ^= g >> 24
                h &= ~g
            index = word(data, 8 + (h % buckets) * 4)
            seen = set()
            while index:
                self.assertLess(index, count)
                self.assertNotIn(index, seen)
                seen.add(index)
                if symbols[index][0] == name:
                    result.append(index)
                index = word(data, 8 + buckets * 4 + index * 4)
        else:
            buckets, first, bloom, shift = struct.unpack_from('>IIII', data)
            h = 5381
            for byte in name.encode():
                h = ((h * 33) + byte) & 0xffffffff
            bloom_word = struct.unpack_from('>Q', data, 16 + ((h // 64) % bloom) * 8)[0]
            if not (bloom_word >> (h % 64) & 1 and bloom_word >> ((h >> shift) % 64) & 1):
                return []
            bucket_at = 16 + bloom * 8
            index = word(data, bucket_at + (h % buckets) * 4)
            if not index:
                return []
            self.assertGreaterEqual(index, first)
            chain_at = bucket_at + buckets * 4
            for _ in range(len(symbols)):
                chain = word(data, chain_at + (index - first) * 4)
                if (chain | 1) == (h | 1) and symbols[index][0] == name:
                    result.append(index)
                if chain & 1:
                    break
                index += 1
            else:
                self.fail('unterminated GNU hash chain')
        return result

    def test_f47_identity_hashes_archives_and_partial_consumption(self):
        expected = [(2, ''), (3, 'reserve3'), (6, ''), (7, 'reserve7')]
        a = self.obj('exportedA', expected[:2], ordinary='ordinary')
        b = self.obj('exportedB', expected[2:])
        duplicate = self.obj('duplicate', expected)
        caller = self.obj('caller')
        self.checked(['llvm-ar', 'rcs', self.root / 'registers.a', b, duplicate])
        for archives, style, strip in itertools.product([False, True], ['both', 'gnu', 'sysv'], [False, True]):
            objects = [a, self.root / 'registers.a'] if archives else [a, b, duplicate]
            flags = ['-shared', '--undefined=exportedB', '--undefined=duplicate', '--hash-style=' + style,
                     *(['-s', '--gc-sections'] if strip else [])]
            for reference in [True, False]:
                result, image = self.gnu_link(objects, flags) if reference else self.link('bald', objects, flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                actual, e, symbols = self.records(image)
                self.assertEqual(actual, expected)
                for hash_style in ['sysv', 'gnu']:
                    if style not in ['both', hash_style]:
                        continue
                    for name in ['exportedA', 'exportedB', 'ordinary']:
                        found = self.lookup(e, symbols, name, hash_style)
                        self.assertEqual(len(found), 1, (name, hash_style, symbols))
                        self.assertNotEqual(symbols[found[0]][1], 13)
                # GNU consumes all emitted register tags and ordinary exports.
                consumed, _ = self.gnu_link([caller, image], output='consumer')
                self.assertEqual(consumed.returncode, 0, consumed.stderr)
        for producer in [True, False]:
            result, partial = self.gnu_link([a, b, duplicate], ['-r'], 'partial') if producer else self.link('bald', [a, b, duplicate], ['-r'], output='partial')
            self.assertEqual(result.returncode, 0, result.stderr)
            result, partial2 = self.link('bald', [partial], ['-r'], output='partial2')
            self.assertEqual(result.returncode, 0, result.stderr)
            for reference in [True, False]:
                result, image = self.gnu_link([partial2], ['-shared']) if reference else self.link('bald', [partial2], ['-shared'])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.records(image)[0], expected)

    def test_f47_conflicts_ordinary_collisions_and_invalid_registers(self):
        cases = [([(2, '')], [(2, 'named')], None), ([(2, 'first')], [(2, 'second')], None),
                 ([(2, 'same')], [(3, 'same')], None), ([(7, 'collision')], [], 'collision')]
        for left, right, ordinary in cases:
            a = self.obj('left', left)
            b = self.obj('right', right, ordinary)
            for reverse in [False, True]:
                objects = [b, a] if reverse else [a, b]
                reference, _ = self.gnu_link(objects, ['-shared'])
                candidate, _ = self.link('bald', objects, ['-shared'])
                self.assertEqual(candidate.returncode == 0, reference.returncode == 0,
                                 (left, right, ordinary, reference.stderr, candidate.stderr))
                self.assertNotIn(b'panicked', candidate.stderr)
        for register in [0, 1, 4, 5, 8, 0xffffffffffffffff]:
            path = self.root / 'invalid.o'
            elf_object(path, [], [{'name': 'invalid_register', 'type': 13, 'value': register}],
                       machine=43, big=True)
            result, _ = self.link('bald', [path], ['-shared'])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'register', result.stderr.lower())
            self.assertNotIn(b'panicked', result.stderr)

    def test_f47_ordinary_declarations_linker_assignments_and_dsos(self):
        declaration = self.obj('declaration', [(7, 'foo')])
        ordinary = self.obj('untyped', suffix='.globl foo\n')
        typed = self.obj('typed', suffix='.globl foo\n.type foo,@object\n')
        weak = self.obj('weak', ordinary='foo', suffix='.weak foo\n')
        private = self.obj('private', suffix='.data\n.local foo\n.type foo,@object\nfoo:.xword 42\n')
        other = self.obj('other')
        assignment = self.root / 'assign.ld'
        assignment.write_text('foo = 42;')
        query = self.root / 'query.ld'
        query.write_text('query = DEFINED(foo); PROVIDE(foo = 42);')
        cases = [([declaration, ordinary], [], False), ([declaration, typed], [], False),
                 ([declaration, weak], [], False), ([declaration, private], [], True),
                 ([declaration, other], ['--defsym=foo=42'], False),
                 ([declaration, other], ['--defsym=foo=other'], False),
                 ([declaration], ['--defsym=alias=foo'], False),
                 ([declaration], ['-T', assignment], False),
                 ([declaration], ['-T', query], True),
                 ([declaration], ['--defsym=unrelated=42'], True)]
        for objects, flags, expected in cases:
            for reverse, mode, flavor in itertools.product([False, True], [['-shared'], ['-shared', '-s'], ['-r']], ['bald', 'ld.lld']):
                inputs = list(reversed(objects)) if reverse else objects
                reference, _ = self.gnu_link(inputs, [*mode, *flags])
                candidate, image = self.link(flavor, inputs, [*mode, *flags])
                self.assertEqual(reference.returncode == 0, expected, reference.stderr)
                self.assertEqual(candidate.returncode == 0, expected, candidate.stderr)
                self.assertNotIn(b'panicked', candidate.stderr)
                if expected and '-shared' in mode:
                    self.assertEqual(self.records(image)[0], [(7, 'foo')])
        provider = self.obj('provider', ordinary='foo')
        result, library = self.gnu_link([provider], ['-shared'], 'provider.so')
        self.assertEqual(result.returncode, 0, result.stderr)
        for reverse, as_needed, flavor in itertools.product([False, True], [False, True], ['bald', 'ld.lld']):
            objects = [library, declaration] if reverse else [declaration, library]
            flags = ['-shared', *(['--as-needed'] if as_needed else [])]
            reference, _ = self.gnu_link(objects, flags)
            candidate, _ = self.link(flavor, objects, flags)
            expected = reverse and as_needed
            self.assertEqual(reference.returncode == 0, expected)
            # LLD retains dependencies non-positionally; its retained provider
            # still conflicts when GNU has already dropped an earlier DSO.
            candidate_expected = expected and flavor == 'bald'
            self.assertEqual(candidate.returncode == 0, candidate_expected,
                             (reverse, as_needed, flavor, candidate.stderr))
            if candidate_expected:
                self.assertEqual(self.records(self.root / 'out')[0], [(7, 'foo')])
            else:
                self.assertIn(b'foo', candidate.stderr)
        for hidden in [False, True]:
            source = ('.data\n.globl foo\n.type foo,@object\n.xword foo\n' if not hidden
                      else '.data\n.globl foo\n.hidden foo\n.type foo,@object\nfoo:.xword 42\n')
            provider = self.obj('provider_extra', suffix=source)
            result, extra = self.gnu_link([provider], ['-shared'], 'extra.so')
            self.assertEqual(result.returncode, 0, result.stderr)
            for flavor in ['bald', 'ld.lld']:
                reference, _ = self.gnu_link([declaration, extra], ['-shared'])
                candidate, image = self.link(flavor, [declaration, extra], ['-shared'])
                self.assertEqual(reference.returncode == 0, hidden)
                self.assertEqual(candidate.returncode == 0, hidden, candidate.stderr)
                if hidden:
                    self.assertEqual(self.records(image)[0], [(7, 'foo')])

    def test_f47_addressless_reservations_do_not_extract_storage(self):
        declaration = self.obj('declaration', [(7, 'foo')])
        provider = self.obj('provider', ordinary='foo')
        self.checked(['llvm-ar', 'rcs', self.root / 'ordinary.a', provider])
        self.checked(['llvm-ar', 'rcs', self.root / 'declaration.a', declaration])
        self.checked(['llvm-ar', 'rcs', self.root / 'combined.a', declaration, provider])
        for inputs in [[self.root / 'declaration.a', self.root / 'ordinary.a'], [self.root / 'combined.a']]:
            for flavor in ['bald', 'ld.lld']:
                reference, _ = self.gnu_link(inputs, ['-shared', '-u', 'declaration'])
                candidate, image = self.link(flavor, inputs, ['-shared', '-u', 'declaration'])
                self.assertEqual(reference.returncode, 0, reference.stderr)
                self.assertEqual(candidate.returncode, 0, candidate.stderr)
                self.assertEqual(self.records(image)[0], [(7, 'foo')])
        for selected in [False, True]:
            flags = ['-shared', *(['-u', 'provider'] if selected else [])]
            objects = [declaration, self.root / 'ordinary.a']
            reference, _ = self.gnu_link(objects, flags)
            candidate, image = self.link('bald', objects, flags)
            self.assertEqual(reference.returncode == 0, not selected)
            self.assertEqual(candidate.returncode == 0, not selected)
            if not selected:
                self.assertEqual(self.records(image)[0], [(7, 'foo')])

    def test_f47_old_cache_cannot_bypass_role_validation(self):
        old = os.environ.get('BALD_COMPLETION_OLD_BINARY')
        if not old:
            self.skipTest('set BALD_COMPLETION_OLD_BINARY for migration coverage')
        old = Path(old).resolve()
        declaration = self.obj('declaration', [(7, 'foo')])
        provider = self.obj('provider', ordinary='foo')
        result, library = self.gnu_link([provider], ['-shared'], 'migration.so')
        self.assertEqual(result.returncode, 0, result.stderr)
        script = self.root / 'migration.ld'
        script.write_text('foo = 42;')
        for flavor in ['bald', 'ld.lld']:
            for objects, flags in [([declaration], ['-shared', '--defsym=foo=42']),
                                   ([declaration], ['-shared', '-T', script]),
                                   ([declaration, library], ['-shared'])]:
                link = self.root / flavor
                link.unlink()
                link.symlink_to(old)
                for _ in range(2):
                    result, _ = self.link(flavor, objects, flags, warm=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                link.unlink()
                link.symlink_to(self.binary)
                self.compare(flavor, objects, flags, success=False)
                image, _ = self.compare(flavor, [declaration], ['-shared'])
                self.assertEqual(self.records(image)[0], [(7, 'foo')])
            archive = self.root / 'ordinary-migration.a'
            archive.unlink(missing_ok=True)
            self.checked(['llvm-ar', 'rcs', archive, provider])
            link = self.root / flavor
            link.unlink()
            link.symlink_to(old)
            result, _ = self.link(flavor, [declaration, archive], ['-shared'], warm=True)
            self.assertNotEqual(result.returncode, 0)
            link.unlink()
            link.symlink_to(self.binary)
            for _ in range(2):
                image, _ = self.compare(flavor, [declaration, archive], ['-shared'])
                self.assertEqual(self.records(image)[0], [(7, 'foo')])

    def test_f47_restarted_add_remove_rename_and_collision(self):
        for reservations in [[(2, ''), (7, 'first')], [(2, ''), (3, 'second'), (7, 'third')],
                             [(3, 'second')], [], [(2, ''), (7, 'first')]]:
            obj = self.obj('exported', reservations, ordinary='ordinary')
            image, _ = self.compare('bald', [obj], ['-shared', '--hash-style=both'])
            self.assertEqual(self.records(image)[0], sorted(reservations))
            self.compare('bald', [obj], ['-shared', '--hash-style=both'])


if __name__ == '__main__':
    Registers.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
