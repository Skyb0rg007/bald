#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Wasm relocation and partial-link regressions; Node 22+, no compiler needed."""
import unittest

from script_support import load_script

f = load_script('test-wasm-link-audit.py', 'wasm_followup_fixtures')
u, name, vec = f.u, f.name, f.vec
PAD, I32_RESULT = f.f.PAD, f.f.I32_RESULT


class LinkingFollowups(f.LinkingAudit):
    def test_section_offsets_in_data_survive_partial_links(self):
        a = self.object('prefix', custom=[('.debug_line', b'abcd')])
        b = self.object('suffix', data=[('offset', '.data', 0, b'\0' * 4, False)],
                        custom=[('.debug_line', b'efgh')])
        index = next(i for i, (k, p) in enumerate(self.parts(b))
                     if k == 0 and p.startswith(name('.debug_line')))
        self.symbols(b, [b'\1\0' + name('offset') + b'\0\0\4', b'\3\2' + u(index)])
        self.relocate(b, 11, [b'\11\6\1\0'])
        for rounds in range(3):
            with self.subTest(rounds=rounds):
                objects = [a, b]
                for i in range(rounds):
                    objects = [self.link(objects, '-r', output=f'offsets-{i}.o')]
                out = self.link(objects, '--export=offset')
                self.assertEqual(self.execute(out,
                    'new DataView(e.memory.buffer).getUint32(e.offset.value,true)'), 4)

        self.link([a, b], '-r', '--incremental', output='cached-offsets.o')
        self.write(b, [(k, p[:-4] + b'\x55\0\0\0' if k == 11 else p)
                       for k, p in self.parts(b)])
        partial = self.link([a, b], '-r', '--incremental', output='cached-offsets.o')
        out = self.link([partial], '--export=offset')
        self.assertEqual(self.execute(out,
            'new DataView(e.memory.buffer).getUint32(e.offset.value,true)'), 4)

    def test_retained_global_address_relocations_are_emitted(self):
        # An unrelocated padded global.get shrinks before the address field.
        # This also tests GLOBAL indices after synthetic/imported globals.
        obj = self.object('global-address',
            imports=[('seed', 2, 'env', 'seed', b'\x7f\0')],
            globals=[('ptr', b'\x7f\0', b'\x23' + PAD + b'\x41' + PAD + b'\x6a\x0b')],
            data=[('data', '.data', 0, b'X', False)], features=['extended-const'])
        self.relocate(obj, 6, [b'\4\12\2\0'])
        out = self.link([obj], '--export=ptr', '--emit-relocs')
        self.assertTrue(any(k == 0 and p.startswith(name('reloc.GLOBAL'))
                            for k, p in self.parts(out)))
        self.assertGreater(self.execute(out, 'e.ptr.value', '{env:{seed:0}}'), 0)
        # Relinking at a different data address must recompute the initializer.
        # Object inputs support function exports; remove final-module export rows.
        self.write(out, [(k, p) for k, p in self.parts(out) if k != 7])
        partial = self.link([out], '-r', output='retained.o')
        out = self.link([partial], '--export=ptr', '--global-base=131072')
        self.assertEqual(self.execute(out, 'e.ptr.value', '{env:{seed:0}}'), 131072)

    def test_function_offsets_can_wrap_below_section_start(self):
        for kind, width in [(8, 4), (22, 8)]:
            for flags in ([], ['--emit-relocs'], ['--compress-relocations', '--strip-debug']):
                # Compression strips debug, so keep the relocation in ordinary metadata.
                with self.subTest(kind=kind, flags=flags):
                    obj = self.object('function-offset', types=[b'\x60\0\0'],
                        functions=[('run', 0, b'\0\x0b')], custom=[('metadata', b'\0' * width)])
                    self.relocate(obj, 'metadata', [bytes([kind, 0, 0, 0x70])])  # -16
                    out = self.link([obj], '--export=run', *flags)
                    actual = int.from_bytes(self.custom(out, 'metadata'), 'little')
                    parts = [(k, p) for k, p in self.parts(obj)
                             if not (k == 0 and p.startswith(name('reloc.test')))]
                    self.write(obj, parts)
                    self.relocate(obj, 'metadata', [bytes([kind, 0, 0, 0])])
                    zero = self.link([obj], '--export=run', *flags)
                    base = int.from_bytes(self.custom(zero, 'metadata'), 'little')
                    self.assertEqual(actual, (base - 16) & ((1 << (width * 8)) - 1))

    def test_debug_relocations_to_discarded_custom_comdats_are_tombstoned(self):
        a = self.comdat('winner', b'A', 'group')
        b = self.comdat('loser', b'B', 'group')
        index = next(i for i, (k, p) in enumerate(self.parts(b))
                     if k == 0 and p.startswith(name('metadata')))
        parts = self.parts(b)
        parts.append((0, name('.debug_info') + b'\0' * 4))
        self.write(b, parts)
        self.symbols(b, [b'\3\2' + u(index)])
        self.relocate(b, '.debug_info', [b'\11\0\0\0'])
        for flags in ([], ['--emit-relocs']):
            with self.subTest(flags=flags):
                out = self.link([a, b], *flags)
                self.assertEqual(self.custom(out, '.debug_info'), b'\xff' * 4)
                self.assertEqual(self.custom(out, 'metadata'), b'A')

    def test_global_relocations_do_not_keep_placeholder_symbols_live(self):
        obj = self.object('global-target', imports=[
            ('unused', 2, 'env', 'unused', b'\x7f\0'),
            ('actual', 2, 'env', 'actual', b'\x7f\0')],
            globals=[('value', b'\x7f\0', b'\x23' + PAD + b'\x0b')])
        self.symbols(obj, [b'\2' + u(0x50) + b'\0' + name('unused'),
                           b'\2' + u(0x50) + b'\1' + name('actual'),
                           b'\2\0\2' + name('value')])
        self.relocate(obj, 6, [b'\7\4\1'])
        for flags in ([], ['--threads=8']):
            with self.subTest(flags=flags):
                # Repeat with the same cache/output to exercise proven plans.
                for _ in range(2):
                    out = self.link([obj], '--export=value', '--incremental', *flags)
                    self.assertEqual(self.execute(out, 'e.value.value', '{env:{actual:42}}'), 42)

    def test_global_type_relocation_keeps_its_target_type(self):
        obj = self.object('global-type', types=[b'\x60\0\1\x7e', I32_RESULT],
                          globals=[('value', b'\x70\0', b'\xd0' + PAD + b'\x0b')])
        self.relocate(obj, 6, [b'\6\4\1'])
        for partial in (False, True):
            with self.subTest(partial=partial):
                objects = [self.link([obj], '-r', output='types.o')] if partial else [obj]
                out = self.link(objects, '--export=value')
                self.assertTrue(self.execute(out, 'e.value.value === null'))

    def test_tls_import_requires_tls_shared_definition(self):
        provider = self.object('provider', data=[('value', '.data', 0, b'X', False)])
        library = self.link([provider], '--shared', '--export=value', output='provider.so')
        consumer = self.object('consumer')
        self.symbols(consumer, [b'\1' + u(0x190) + name('value')])
        self.assertIn('TLS', self.link([consumer, library], '--shared', '--shared-memory',
            '--extra-features=atomics,bulk-memory', '--allow-undefined', ok=False))
        # Matching ordinary data remains accepted.
        self.symbols(consumer, [b'\1' + u(0x90) + name('value')])
        self.link([consumer, library], '--shared', '--allow-undefined')

    def test_unresolved_tls_and_ordinary_data_cannot_share_a_symbol(self):
        plain = self.object('ordinary-declaration')
        tls = self.object('tls-declaration')
        self.symbols(plain, [b'\1' + u(0x90) + name('value')])
        self.symbols(tls, [b'\1' + u(0x190) + name('value')])
        for objects in ([plain, tls], [tls, plain]):
            for flags in (['-r'], ['--shared', '--shared-memory', '--allow-undefined',
                                   '--extra-features=atomics,bulk-memory']):
                with self.subTest(first=objects[0].name, flags=flags):
                    self.assertIn('TLS', self.link(objects, *flags, ok=False))

    def test_partial_wrap_preserves_explicit_export_names(self):
        obj = self.object('wrapped-export', types=[I32_RESULT], functions=[
            ('foo', 0, b'\0\x41\1\x0b'), ('__wrap_foo', 0, b'\0\x41\2\x0b')])
        parts = self.parts(obj)
        parts.insert(2, (7, vec([name('foo') + b'\0\0'])))
        self.write(obj, parts)
        direct = self.link([obj], '--wrap=foo', output='direct.wasm')
        partial = self.link([obj], '-r', '--wrap=foo', output='wrapped.o')
        partial = self.link([partial], '-r', output='wrapped-again.o')
        out = self.link([partial])
        self.assertEqual(self.execute(out, 'Object.keys(e)'), self.execute(direct, 'Object.keys(e)'))
        # Explicit object exports retain the unwrapped body and spelling.
        self.assertEqual(self.execute(out, 'e.foo()'), 1)
        self.assertEqual(self.execute(direct, 'e.foo()'), 1)

    def test_native_tls_declarations_must_match_definitions(self):
        provider = self.object('native', data=[('value', '.data', 0, b'X', False)])
        consumer = self.object('native-tls', types=[I32_RESULT],
            imports=[('got', 2, 'GOT.mem', 'value', b'\x7f\x01')],
            functions=[('address', 0, b'\0\x23' + PAD + b'\x0b')], features=['bulk-memory', 'atomics'])
        self.symbols(consumer, [b'\1' + u(0x110) + name('value'), b'\0\0\0' + name('address')])
        self.relocate(consumer, 10, [b'\7\4\0'])
        for objects in ([provider, consumer], [consumer, provider]):
            for flags in (['--shared', '--shared-memory', '--export=address', '--allow-undefined'], ['-r']):
                with self.subTest(first=objects[0].name, flags=flags):
                    self.assertIn('TLS', self.link(objects, *flags, ok=False))


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(LinkingFollowups(n) for n in LinkingFollowups.__dict__ if n.startswith('test_'))


if __name__ == '__main__':
    unittest.main()
