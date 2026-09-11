#!/usr/bin/env python3
"""Host dependency parser contracts, runnable without each host's loader."""
import unittest
from wasm_package import macho_dependencies, pe_dependencies, llvm_dependency

class HostInspection(unittest.TestCase):
    def test_macho_loader_names_with_spaces(self):
        self.assertEqual(macho_dependencies('''/SDK with spaces/libLTO.dylib:
\t@rpath/libLTO.dylib (compatibility version 1.0.0, current version 22.0.0)
\t/SDK with spaces/libLLVM.dylib (compatibility version 1.0.0, current version 22.0.0)
\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.0.0)
'''), ['@rpath/libLTO.dylib', '/SDK with spaces/libLLVM.dylib', '/usr/lib/libSystem.B.dylib'])

    def test_pe_imports_and_classification(self):
        self.assertEqual(pe_dependencies('''Import {
  Name: LLVM-C.dll
  Symbol: LLVMFoo (42)
}
Import {
  Name: KERNEL32.dll
}
'''), ['LLVM-C.dll', 'KERNEL32.dll'])
        for name in ('LTO.dll', 'LLVM-C.dll', '@rpath/libLLVM.dylib', 'libLLVM.so.22'):
            self.assertTrue(llvm_dependency(name), name)
        for name in ('KERNEL32.dll', 'libSystem.B.dylib', 'libstdc++.so.6'):
            self.assertFalse(llvm_dependency(name), name)

if __name__ == '__main__': unittest.main()
