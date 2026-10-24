#!/usr/bin/env python3
"""Additional F79-F88 contract checks using independently decoded bytes/Node."""
import hashlib
import ctypes
import ctypes.util
import subprocess
import unittest
from script_support import load_script

a = load_script('test-wasm-link-audit.py', 'f79_f88_fixtures')
f = a.f


class Contracts(a.LinkingAudit):
    def test_sha1_ids_cover_growing_and_shrinking_final_and_partial_outputs(self):
        for partial in [False, True]:
            previous = None
            for size in [0, 127, 128, 16384, 1]:
                obj = self.object('changing', custom=[('payload', b'x' * size)])
                flags = ['-r'] if partial else []
                out = self.link([obj], *flags, '--build-id=sha1')
                data = bytearray(out.read_bytes())
                payload = next(p for k, p in self.parts(out)
                               if k == 0 and p.startswith(f.name('build_id')))
                length, at = self.read_u(payload, len(f.name('build_id')))
                self.assertEqual(length, 20)
                value = payload[at:]
                self.assertEqual(len(value), 20)
                self.assertTrue(data.endswith(value))
                data[-20:] = b' ' * 20
                chunks = b''.join(hashlib.sha1(data[i:i + 1048576]).digest()
                                  for i in range(0, len(data), 1048576))
                self.assertEqual(value, hashlib.sha1(chunks).digest())
                self.assertNotEqual(value, previous)
                previous = value
                if not partial:
                    self.assertTrue(self.execute(out, 'true'))

    def test_fast_ids_use_independent_xxhash_chunk_tree_and_fixed_ids_stay_fixed(self):
        library = ctypes.util.find_library('xxhash')
        if not library:
            self.skipTest('independent fast-ID oracle requires libxxhash')
        xxh = ctypes.CDLL(library).XXH3_64bits
        xxh.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        xxh.restype = ctypes.c_uint64
        def hash_bytes(data):
            return xxh(bytes(data), len(data)).to_bytes(8, 'little')
        for partial in [False, True]:
            for size in [1, 1048575, 1048577, 1]:
                obj = self.object('fast-changing', custom=[('payload', b'x' * size)])
                flags = ['-r'] if partial else []
                out = self.link([obj], *flags, '--build-id=fast')
                data = bytearray(out.read_bytes())
                value = bytes(data[-16:])
                data[-16:] = b' ' * 16
                chunks = b''.join(hash_bytes(data[i:i + 1048576])
                                  for i in range(0, len(data), 1048576))
                expected = bytearray(hashlib.sha1(bytes.fromhex('a1fa482d0e22038d338b521cd6d212b2')
                                                   + hash_bytes(chunks)).digest()[:16])
                expected[6] = 0x50 | (expected[6] & 15)
                expected[8] = 0x80 | (expected[8] & 63)
                self.assertEqual(value, expected)
                out = self.link([obj], *flags, '--build-id=0x1234')
                self.assertTrue(out.read_bytes().endswith(b'\x12\x34'))
                out = self.link([obj], *flags, '--build-id=none')
                self.assertFalse(any(k == 0 and p.startswith(f.name('build_id')) for k, p in self.parts(out)))

    def test_stub_dependency_waivers_and_recovery(self):
        stub = self.dir / 'host.stub'
        stub.write_text('#STUB\nhost: required\nunused: absent\n')
        obj = self.object('use', types=[b'\x60\0\0'],
                          imports=[('host', 0, 'env', 'host', b'\0')],
                          functions=[('run', 0, b'\0\x10' + f.PAD + b'\x0b')])
        self.relocate(obj, 10, [b'\0\4\0'])
        provider = self.object('provider', types=[b'\x60\0\0'],
                               functions=[('required', 0, b'\0\x0b')])
        for policy in [[], ['--allow-undefined'], ['--unresolved-symbols=ignore-all']]:
            with self.subTest(policy=policy):
                self.assertIn('required', self.link([obj, stub], '--export=run', *policy, ok=False))
                out = self.link([obj, stub, provider], '--export=run', *policy)
                self.assertTrue(self.execute(out, '(e.run(),true)', '{env:{host:()=>{}}}'))
        # An unactivated stub must not demand either missing dependency.
        out = self.link([provider, stub])
        self.assertTrue(self.execute(out, 'true'))

    def test_stub_transitive_archive_dependencies_under_full_and_thin_lto(self):
        stub = self.dir / 'lto.stub'
        stub.write_text('#STUB\nhost: required\nhost_second: leaf,required\n')
        for mode in ['full', 'thin']:
            objects = []
            for label, source in [('root', 'extern void host(void); void run(void){host();}'),
                                  ('support', 'extern void host_second(void); void required(void){host_second();}'),
                                  ('leaf', 'void leaf(void){}')]:
                path = self.dir / (label + '.c')
                path.write_text(source)
                obj = path.with_suffix('.o')
                result = subprocess.run(['clang', '-target', 'wasm32', '-flto=' + mode,
                                         '-c', str(path), '-o', str(obj)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                objects.append(obj)
            archive = self.dir / 'support.a'
            for complete in [False, True]:
                archive.unlink(missing_ok=True)
                result = subprocess.run(['llvm-ar', 'rcs', str(archive),
                                         *map(str, objects[1:] if complete else objects[1:2])],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                for inputs in [[objects[0], stub, archive], [archive, stub, objects[0]]]:
                    with self.subTest(mode=mode, complete=complete, first=str(inputs[0])):
                        if complete:
                            out = self.link(inputs, '--export=run', '--allow-undefined')
                            self.assertTrue(self.execute(out, '(e.run(),true)',
                                '{env:{host:()=>{},host_second:()=>{}}}'))
                        else:
                            self.assertIn('leaf', self.link(inputs, '--export=run',
                                '--allow-undefined', ok=False))

    def test_shared_global_dependency_diamond_and_cycle_after_partials(self):
        consumer = self.object('diamond', imports=[('seed', 2, 'env', 'seed', b'\x7f\0')],
            globals=[('left', b'\x7f\0', b'\x23\0\x0b'),
                     ('right', b'\x7f\0', b'\x23\0\x0b'),
                     ('top', b'\x7f\0', b'\x23\1\x23\2\x6a\x0b')],
            features=['extended-const'])
        provider = self.object('seed', globals=[('seed', b'\x7f\0', b'\x41\x2a\x0b')])
        cyclic = self.object('cycle', imports=[('top', 2, 'env', 'top', b'\x7f\0')],
            globals=[('seed', b'\x7f\0', b'\x23\0\x0b')])
        for reverse in [False, True]:
            inputs = [provider, consumer] if reverse else [consumer, provider]
            for depth in range(3):
                objects = inputs
                for stage in range(depth):
                    objects = [self.link(objects, '-r', output=f'diamond{stage}.o')]
                out = self.link(objects, '--export=top')
                self.assertEqual(self.execute(out, 'e.top.value'), 84)
            self.assertIn('cyclic global initializer', self.link([consumer, cyclic], '--export=top', ok=False))

    def test_type_and_global_dependencies_after_two_partial_links(self):
        # Run established nonfunction type and weak-index controls on a
        # repeated producer route as well as their original direct routes.
        original = self.link
        def repeated(objects, *flags, **kwargs):
            if '-r' not in flags and kwargs.get('ok', True):
                for stage in range(2):
                    objects = [original(objects, '-r', output=f'repeated{stage}.o')]
            return original(objects, *flags, **kwargs)
        self.link = repeated
        self.test_types_used_only_by_globals_and_tables_survive_pruning()
        self.test_weak_function_index_uses_keep_trap_stubs()


if __name__ == '__main__':
    unittest.main()
