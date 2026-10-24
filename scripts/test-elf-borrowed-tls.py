#!/usr/bin/env python3
"""ELF family regression against GNU ld and pinned LLD."""
import subprocess
import sys
import unittest
from script_support import load_script

base = load_script("test-z4-resolution.py", "family_support")
# The shared fixture module owns reference linker paths.
base.GNU = base.base.GNU


class Family(unittest.TestCase):
    setUp = base.Resolution.setUp
    run_tool = base.Resolution.run_tool
    obj = base.Resolution.obj
    elf_linkers = base.Resolution.elf_linkers
    read = base.Resolution.read
    dso = base.Resolution.dso
    symbol = base.Resolution.symbol


    def test_borrowed_tls_types(self):
        for alias in [False, True]:
            for donor_tls in [False, True]:
                donor = self.obj('donor',
                                 ('.section .tdata,"awT",@progbits\n' if donor_tls else '.data\n') +
                                 '.globl value\n.type value,@' + ('tls_object' if donor_tls else 'object') +
                                 '\nvalue: .quad 0\n')
                for reference_tls in [False, True]:
                    name = 'alias' if alias else 'value'
                    user = self.obj('user', f'.globl {name}\n.type {name},@' +
                                    ('tls_object' if reference_tls else 'object') +
                                    f'\n.data\n.quad {name}\n')
                    for ref, candidate in self.elf_linkers():
                        # Confirm the two reference-supported mismatch directions.
                        if donor_tls == reference_tls:
                            expected = True
                        elif donor_tls:
                            if ref == base.GNU:
                                continue
                            expected = False
                        else:
                            if ref != base.GNU:
                                continue
                            expected = False
                        # References defer mismatch checks for CLI aliases. GNU's
                        # borrowed TLS alias evaluation differs even for matching types.
                        if alias and donor_tls and ref == base.GNU:
                            continue
                        expected = expected or alias
                        for borrowed in [False, True]:
                            for linker in [ref, candidate]:
                                with self.subTest(tls=donor_tls, reference_tls=reference_tls,
                                                  borrowed=borrowed, alias=alias, linker=str(linker)):
                                    result = self.run_tool([linker, '-r', '-o', 'out', user,
                                                           *(['--just-symbols=' + donor] if borrowed else [donor]),
                                                           *(['--defsym=alias=value'] if alias else [])],
                                                          success=False)
                                    self.assertEqual(result.returncode == 0, expected, result.stderr)
                                    if not expected:
                                        self.assertIn('TLS', result.stderr)


if __name__ == "__main__":
    unittest.main()
