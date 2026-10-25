#!/usr/bin/env python3
"""F67: DLL/ILT ownership, rebasing and independent pseudo-relocation application."""
from pathlib import Path
import struct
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
            flags = ['/entry:entry', '/subsystem:console', '/lldmingw', '--disable-runtime-pseudo-reloc']
            result, _ = self.link('lld-link', [obj, *libraries], flags)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'requires runtime pseudo-relocations', result.stderr)

    def test_f67_pseudo_fields_and_rebased_import_values_across_architectures(self):
        for arch in ['x86_64', 'i686', 'aarch64']:
            with self.subTest(arch=arch):
                libraries = self.libraries(arch)
                width = 4 if arch == 'i686' else 8
                word = '.long' if width == 4 else '.quad'
                entry = '_entry' if arch == 'i686' else 'entry'
                runtime = '__pei386_runtime_relocator' if arch == 'i686' else '_pei386_runtime_relocator'
                # Match target decoration for the synthetic list markers.
                prefix = '_' if arch == 'i686' else ''
                bounds = f'{word} {prefix}__RUNTIME_PSEUDO_RELOC_LIST__\n{word} {prefix}__RUNTIME_PSEUDO_RELOC_LIST_END__\n'
                first, second = ('_first', '_second') if arch == 'i686' else ('first', 'second')
                for addend in [0, 12, 0]:
                    source = f'.text\n.globl {entry}, {runtime}\n{entry}:ret\n{runtime}:ret\n.data\n' + bounds
                    source += f'{word} {first}+{addend}\n{word} {second}+8\n.long {first}-.\n.long 0\n'
                    obj = self.obj('runtime', source, arch+'-windows-msvc')
                    flags = ['/entry:entry', '/subsystem:console', '/lldmingw', '/opt:noref,noicf', '/timestamp:0']
                    for mode in ['reference', 'fresh', 'warm']:
                        reference = mode == 'reference'
                        if reference:
                            result, image = self.link('lld-link', [obj, *libraries], flags, reference=True, output='reference')
                            if arch == 'aarch64':
                                self.assertNotEqual(result.returncode, 0)
                                self.assertIn(b'IMAGE_REL_ARM64_REL32', result.stderr)
                                continue
                            self.assertEqual(result.returncode, 0, result.stderr)
                        else:
                            result, image = self.link('lld-link', [obj, *libraries], [*flags, '/incremental'], warm=mode == 'warm', output='out' if mode == 'warm' else 'fresh/out')
                            self.assertEqual(result.returncode, 0, result.stderr)
                        pe = Pe(image)
                        data = pe.sections[b'.data'][1]
                        start, end = pe.integer(data)-pe.base, pe.integer(data+width)-pe.base
                        self.assertEqual(bytes(pe.memory[start:start+12]), struct.pack('<III', 0, 0, 1))
                        records = [struct.unpack_from('<III', pe.memory, at) for at in range(start+12, end, 12)]
                        self.assertEqual([site-data for _, site, _ in records], [2*width, 3*width, 4*width])
                        self.assertEqual([bits for _, _, bits in records], [8*width, 8*width, 32])
                        slots = pe.imports()
                        pe.rebase(0x320000)
                        addresses = {('alpha.dll', 'first'): pe.base+0x50000, ('beta.dll', 7): pe.base+0x60000}
                        for slot, site, bits in records:
                            correction = addresses[slots[slot]] - (pe.base+slot)
                            value = (pe.integer(site, bits//8)+correction) % (1 << bits)
                            pe.memory[site:site+bits//8] = value.to_bytes(bits//8, 'little')
                        self.assertEqual(pe.integer(data+2*width), addresses[('alpha.dll', 'first')]+addend)
                        self.assertEqual(pe.integer(data+3*width), addresses[('beta.dll', 7)]+8)
                        self.assertEqual(pe.integer(data+4*width, 4), (addresses[('alpha.dll', 'first')]-(pe.base+data+4*width)) % (1 << 32))
                # The runtime is mandatory; disabled auto-import must leave unresolved names.
                obj = self.obj('runtime', source.replace(f'.globl {entry}, {runtime}', f'.globl {entry}').replace(f'{runtime}:ret\n', ''), arch+'-windows-msvc')
                for extra, diagnostic in [([], b'_pei386_runtime_relocator'), (['--disable-auto-import'], b'first')]:
                    result, _ = self.link('lld-link', [obj, *libraries], [*flags, *extra])
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(diagnostic, result.stderr)


if __name__ == '__main__':
    unittest.main()
