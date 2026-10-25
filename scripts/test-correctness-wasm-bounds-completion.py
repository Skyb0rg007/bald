#!/usr/bin/env python3
"""F62: instantiated registry bounds through partial producers and edits."""
import os
import unittest
from script_support import load_script

base = load_script('test-wasm.py', 'completion_wasm')


class Bounds(base.WasmTests):
    def test_f62_partial_bounds_weak_liveness_and_explicit_definitions(self):
        previous = os.environ.get('BALD_CACHE')
        os.environ['BALD_CACHE'] = str(self.dir / 'cache')
        def restore():
            if previous is None: os.environ.pop('BALD_CACHE', None)
            else: os.environ['BALD_CACHE'] = previous
        self.addCleanup(restore)
        for wide in [False, True]:
            target = ['--target=wasm64'] if wide else []
            mode = ['-mwasm64'] if wide else []
            self.node_flags = base.MEMORY64_NODE_FLAGS if wide else []
            first = self.obj('registry-first', '__attribute__((section("items"),used)) int first=21; '
                'extern int __start_items[],__stop_items[]; int result(void) { int n=0; '
                'for (int *p=__start_items;p<__stop_items;p++) n+=*p; return n; }', *target)
            for keep in [True, False, True]:
                second = self.obj('registry-second', '__attribute__((section("items")' +
                                  (',used' if keep else '') + ')) int second=21;', *target)
                expected = 42 if keep else 21
                for producer in base.differential_linkers(wide):
                    inputs = [first, second]
                    for _ in range(2):
                        inputs = [self.partial(inputs, *mode, linker=producer)]
                    oracle = self.link(inputs, '--export=result', '--export=__start_items',
                                       '--export=__stop_items', *mode, linker=base.LLD)
                    staged = self.execute(oracle, '[e.result(),Number(e.__stop_items.value-e.__start_items.value)]')
                    # A partial producer can coalesce same-name data into one
                    # GC unit. Its bounds must cover the actual retained unit.
                    self.assertIn(staged, [[21, 4], [42, 8]])
                    for consumer in base.differential_linkers(wide):
                        output = self.link(inputs, '--export=result', '--export=__start_items',
                                           '--export=__stop_items', *mode, linker=consumer)
                        result = self.execute(output, '[e.result(),Number(e.__stop_items.value-e.__start_items.value)]')
                        self.assertEqual(result, staged, (wide, keep, producer, consumer))
                warm = self.link([first, second], '--export=result', '--incremental', *mode)
                self.assertEqual(self.execute(warm, 'e.result()'), expected)
            explicit = self.obj('explicit', 'int __start_items=1,__stop_items=2; '
                                'int result(void){return __start_items+__stop_items;}', *target)
            for producer in base.differential_linkers(wide):
                partial = self.partial([explicit], *mode, linker=producer)
                for consumer in base.differential_linkers(wide):
                    output = self.link([partial], '--export=result', *mode, linker=consumer)
                    self.assertEqual(self.execute(output, 'e.result()'), 3)


if __name__ == '__main__':
    loader = unittest.TestLoader()
    loader.testMethodPrefix = 'test_f62'
    unittest.main(testLoader=loader)
