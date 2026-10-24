#!/usr/bin/env -S uv run --managed-python --script
"""Cross GNU-independent Wasm metadata through zero, one and two partial links."""
import itertools
import subprocess
import unittest
from script_support import load_script
from reference_lld import reference_lld

a = load_script('test-wasm-link-audit.py', 'repeated_partial_fixtures')
f = a.f
REF = reference_lld('wasm-ld')


class RepeatedPartials(a.LinkingAudit):
    def stages(self):
        return [(), (f.BINARY,), (REF,), *itertools.product([f.BINARY, REF], repeat=2)]

    def linked_by(self, linker, inputs, *flags, output):
        out = self.dir / output
        result = subprocess.run(list(map(str, [linker, '--no-entry', *flags, *inputs, '-o', out])),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, f'{linker}: {result.stderr}')
        return out

    def partials(self, inputs, stages):
        for index, linker in enumerate(stages):
            inputs = [self.linked_by(linker, inputs, '-r', output=f'stage{index}.o')]
        return inputs

    def test_import_identity_after_each_producer_sequence(self):
        for kind, ty, host in [(0, b'\0', '()=>13'), (2, b'\x7f\0', '42'),
                              (4, b'\0\0', 'new WebAssembly.Tag({parameters:[]})'),
                              (5, b'\x70\0\1', 'new WebAssembly.Table({initial:1,element:"anyfunc"})')]:
            implicit = self.object('implicit', types=[b'\x60\0\0'],
                imports=[('same', kind, 'env', 'same', ty)])
            self.symbols(implicit, [bytes([kind]) + f.u(0x90) + b'\0'])
            explicit = self.object('explicit', types=[b'\x60\0\0'],
                imports=[('same', kind, 'env', 'actual', ty)])
            for stages, reverse in itertools.product(self.stages(), [False, True]):
                inputs = [explicit, implicit] if reverse else [implicit, explicit]
                objects = self.partials(inputs, stages)
                for final in [f.BINARY, REF]:
                    with self.subTest(kind=kind, stages=list(map(str, stages)), final=str(final), reverse=reverse):
                        out = self.linked_by(final, objects, '--allow-undefined', '--no-gc-sections', output='final.wasm')
                        imports = self.execute(out, 'WebAssembly.Module.imports(m)', '{env:{actual:' + host + '}}')
                        self.assertEqual([(i['module'], i['name']) for i in imports], [('env', 'actual')])

    def test_initializer_dependency_after_nonidentity_maps(self):
        consumer = self.object('consumer', imports=[('seed', 2, 'env', 'seed', b'\x7f\0')],
            globals=[('value', b'\x7f\0', b'\x23' + f.PAD + b'\x0b')])
        self.relocate(consumer, 6, [b'\7\4\0'])
        provider = self.object('provider', globals=[('decoy', b'\x7f\0', b'\x41\x33\x0b'),
                                                   ('seed', b'\x7f\0', b'\x41\x2a\x0b')])
        # LLVM 23's global.get relocation/reordering does not preserve this
        # producer extension (see the saved independent validation probe).
        # Exercise Bald's own repeated partial route without treating invalid
        # reference output as a correctness oracle.
        for depth, reverse in itertools.product(range(3), [False, True]):
            stages = [f.BINARY] * depth
            inputs = [provider, consumer] if reverse else [consumer, provider]
            objects = self.partials(inputs, stages)
            with self.subTest(depth=depth, reverse=reverse):
                out = self.linked_by(f.BINARY, objects, '--export=value', output='final.wasm')
                self.assertEqual(self.execute(out, 'e.value.value'), 42)
                exports = self.execute(out, 'WebAssembly.Module.exports(m).map(x=>x.name)')
                self.assertEqual(len(exports), len(set(exports)))

    def test_custom_discard_units_after_each_producer_sequence(self):
        first = self.comdat('first', b'A', 'first-group')
        second = self.comdat('second', b'B', 'second-group')
        losing = self.comdat('losing', b'X', 'first-group')
        ordinary = self.object('ordinary', custom=[('metadata', b'C')])
        for stages in self.stages():
            objects = self.partials([first, second, ordinary, losing], stages)
            for final in [f.BINARY, REF]:
                with self.subTest(stages=list(map(str, stages)), final=str(final)):
                    out = self.linked_by(final, objects, output='final.wasm')
                    self.assertEqual(self.custom(out, 'metadata'), b'ABC')
                    self.assertTrue(self.execute(out, 'true'))


if __name__ == '__main__':
    unittest.main()
