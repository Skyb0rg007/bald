#!/usr/bin/env python3
"""DLL/ILT ownership, rebasing and independent pseudo-relocation application."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_pe_image import Pe

Audit.binary = Path(sys.argv.pop(1)).resolve()


class AutoImport(Audit):
    def libraries(self, arch):
        machine = {'x86_64': 'i386:x86-64', 'i686': 'i386', 'aarch64': 'arm64'}[arch]
        libraries = []
        for name, symbol, ordinal in [('alpha', 'first', False), ('beta', 'second', True)]:
            definition = self.root / (name + '.def')
            definition.write_text(f'LIBRARY {name}.dll\nEXPORTS\n{symbol} ' + ('@7 NONAME ' if ordinal else '') + 'DATA\n')
            library = self.root / (name + '.lib')
            self.checked(['llvm-dlltool', '-m', machine, '-d', definition, '-l', library])
            libraries.append(library)
        return libraries

    def test_f67_loader_singletons_keep_dll_and_ordinal_ownership(self):
        libraries = self.libraries('x86_64')
        for order in [libraries, libraries[::-1]]:
            for symbols in [('first', 'second', 'second', 'first'), ('second', 'first', 'first', 'second')]:
                source = '.text\n.globl entry\nentry:ret\n.data\n' + ''.join(f'.quad {s}\n' for s in symbols)
                obj = self.obj('pointers', source, 'x86_64-windows-msvc')
                flags = ['-m', 'i386pep', '-e', 'entry', '--disable-runtime-pseudo-reloc']
                image, _ = self.compare('bald', [obj, *order], flags)
                pe = Pe(image)
                slots = pe.imports()
                data = pe.sections[b'.data'][1]
                expected = {'first': ('alpha.dll', 'first'), 'second': ('beta.dll', 7)}
                for i, symbol in enumerate(symbols):
                    self.assertEqual(slots[data+8*i], expected[symbol])
                # Rebase first, then apply the loader's imported values, as Windows does.
                pe.rebase(0x230000)
                values = {('alpha.dll', 'first'): pe.base+0x90000, ('beta.dll', 7): pe.base+0xa0000}
                for site, identity in slots.items():
                    pe.memory[site:site+8] = values[identity].to_bytes(8, 'little')
                self.assertEqual([pe.integer(data+8*i) for i in range(4)], [values[expected[s]] for s in symbols])
                self.compare('bald', [obj, *order], flags)
                invalid = self.obj('pointers', source.replace('.quad '+symbols[0], '.quad '+symbols[0]+'+8', 1), 'x86_64-windows-msvc')
                result, _ = self.link('bald', [invalid, *order], flags, warm=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'requires runtime pseudo-relocations', result.stderr)
                self.obj('pointers', source, 'x86_64-windows-msvc')
                self.compare('bald', [obj, *order], flags)

    def test_f67_loader_only_refuses_other_architectures_and_disabled_auto_import(self):
        for arch in ['x86_64', 'i686', 'aarch64']:
            libraries = self.libraries(arch)
            prefix = '_' if arch == 'i686' else ''
            word = '.long' if arch == 'i686' else '.quad'
            obj = self.obj('unsupported', f'.text\n.globl {prefix}entry\n{prefix}entry:ret\n.data\n{word} {prefix}first\n', arch+'-windows-msvc')
            flags = ['/entry:entry', '/subsystem:console', '/lldmingw', '/runtime-pseudo-reloc:no']
            result, _ = self.link('lld-link', [obj, *libraries], flags)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'requires runtime pseudo-relocations', result.stderr)


if __name__ == '__main__':
    unittest.main()
