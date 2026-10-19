#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Host dependency parser contracts, runnable without each host's loader."""
import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile
import wasm_package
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

    def test_macho_resolution_and_missing_runtime(self):
        with tempfile.TemporaryDirectory(prefix='SDK with spaces ') as directory:
            root = Path(directory)
            binary = root/'bin'/'worker'
            binary.parent.mkdir()
            library = root/'lib'/'libLLVM.dylib'
            library.parent.mkdir()
            library.write_bytes(b'library')
            responses = {
                '-L': f"{binary}:\n\t@rpath/libLTO.dylib (compatibility version 1)\n"
                      "\t@rpath/libLLVM.dylib (compatibility version 1)\n"
                      "\t/usr/lib/libSystem.B.dylib (compatibility version 1)",
                '-D': f"{binary}:\n@rpath/libLTO.dylib",
                '-l': 'cmd LC_RPATH\ncmdsize 48\npath @loader_path/../lib (offset 12)',
            }
            with patch.object(wasm_package.sys, 'platform', 'darwin'), \
                 patch.object(wasm_package, 'run', side_effect=lambda _, flag, path: responses[flag]):
                deps = wasm_package.dependencies(binary)
                self.assertEqual(deps['@rpath/libLLVM.dylib'], library.resolve())
                self.assertNotIn('@rpath/libLTO.dylib', deps)
                self.assertEqual(deps['/usr/lib/libSystem.B.dylib'], Path('/usr/lib/libSystem.B.dylib'))
                library.unlink()
                with self.assertRaisesRegex(RuntimeError, 'Cannot resolve @rpath/libLLVM'):
                    wasm_package.dependencies(binary)

    def test_windows_sdk_resolution_without_path(self):
        with tempfile.TemporaryDirectory(prefix='SDK with spaces ') as directory:
            root = Path(directory)
            sdk = root/'SDK'; sdk.mkdir()
            library = sdk/'LLVM-C.dll'; library.write_bytes(b'library')
            system = root/'Windows'/'System32'; system.mkdir(parents=True)
            (system/'KERNEL32.dll').write_bytes(b'system')
            imports = 'Name: LLVM-C.dll\nName: KERNEL32.dll\nName: api-ms-win-core-synch-l1-2-0.dll'
            with patch.object(wasm_package.sys, 'platform', 'win32'), \
                 patch.dict(wasm_package.os.environ, {'PATH': '', 'SystemRoot': str(system.parent)}), \
                 patch.object(wasm_package, 'run', return_value=imports):
                deps = wasm_package.dependencies(root/'worker.exe', [sdk], 'readobj')
                self.assertEqual(deps['LLVM-C.dll'], library.resolve())
                self.assertEqual(deps['KERNEL32.dll'], (system/'KERNEL32.dll').resolve())
                self.assertIn('api-ms-win-core-synch-l1-2-0.dll', deps)
                library.unlink()
                with self.assertRaisesRegex(RuntimeError, 'Cannot resolve LLVM-C.dll'):
                    wasm_package.dependencies(root/'worker.exe', [sdk], 'readobj')

if __name__ == '__main__': unittest.main()
