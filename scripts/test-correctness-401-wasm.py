#!/usr/bin/env python3
"""Wasm TLS and partial-link errors from frozen backlog entries 426–429."""
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit


class Wasm(Audit):
    def source(self, name, text):
        source = self.root / (name + '.c')
        source.write_text(text)
        output = source.with_suffix('.o')
        self.checked(['clang', '--target=wasm32', '-O1', '-matomics', '-mbulk-memory', '-c', source, '-o', output])
        return output

    def test_f454_undefined_tls_cannot_alias_the_first_tls_variable(self):
        own = self.source('own', '_Thread_local int own = 1234; int *mine(void){return &own;}')
        for weak in [False, True]:
            other = self.source('other', 'extern _Thread_local int missing ' + ('__attribute__((weak))' if weak else '') + '; int *other(void){return &missing;}')
            for policy in [[], ['--allow-undefined'], ['--unresolved-symbols=ignore-all'], ['--warn-unresolved-symbols']]:
                for reference in [True, False]:
                    result, _ = self.link('wasm-ld', [own, other], ['--no-entry', '--export-all', *policy], reference=reference)
                    self.assertNotEqual(result.returncode, 0, (weak, policy))
                    if weak or policy:
                        self.assertIn(b'cannot be used against an undefined symbol', result.stderr)

    def test_f455_partial_links_enforce_thread_context_objects(self):
        obj = self.source('stack', 'int f(int x){volatile int a[4]; a[0]=x; return a[0];}')
        for reference in [True, False]:
            result, _ = self.link('wasm-ld', [obj], ['-r', '--cooperative-threading'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'object file uses globals for thread context', result.stderr)
        result, _ = self.link('wasm-ld', [obj], ['-r'])
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    Wasm.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
