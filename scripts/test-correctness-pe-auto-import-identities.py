#!/usr/bin/env python3
"""F67-R1/R2: exact byte aliases, retained edits and independent runtime writes."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit
from correctness_pe_image import Pe

Audit.binary = Path(sys.argv.pop(1)).resolve()
NAMES = [b'dabcdefg', b'd\xc3\xa9abcde', b'd\xffabcdef', b'd\xc3abcdef',
         b'd abcdxx', b'd=abcdxx', b'=dabcdef', b'd==abcxx', b'd\tabcdxx']


def raw_imports(pe):
    """Read ILT identities without decoding arbitrary symbol bytes."""
    rva, size = pe.directory(1)
    result = {}
    for at in range(rva, rva + size, 20):
        lookup, _, _, dll, iat = struct.unpack_from('<5I', pe.memory, at)
        if not lookup:
            break
        dll_name = bytes(pe.memory[dll:]).split(b'\0', 1)[0]
        for index in range(len(pe.memory) // pe.width):
            value = pe.integer(lookup + index * pe.width)
            if not value:
                break
            assert not value >> (pe.bits - 1)
            name = bytes(pe.memory[value + 2:]).split(b'\0', 1)[0]
            result[iat + index * pe.width] = (dll_name, name)
        else:
            raise AssertionError('unterminated import table')
    return result


class ByteAutoImport(Audit):
    def fixture(self, arch, name, addend=0, direct=False, bounds=True):
        symbol = ('__imp_' if direct else '') + 'dXXXXXXX'
        markers = '.quad __RUNTIME_PSEUDO_RELOC_LIST__\n.quad __RUNTIME_PSEUDO_RELOC_LIST_END__\n' if bounds else ''
        source = ('.text\n.globl entry, _pei386_runtime_relocator\nentry: ret\n'
                  '_pei386_runtime_relocator: ret\n.data\n' + markers + f'.quad {symbol}+{addend}\n')
        obj = self.obj('consumer', source, arch+'-windows-msvc')
        template = obj.read_bytes()
        self.assertEqual(template.count(b'dXXXXXXX'), 1)
        self.assertEqual(len(name), 8)
        obj.write_bytes(template.replace(b'dXXXXXXX', name))
        definition = self.root / 'provider.def'
        definition.write_bytes(b'LIBRARY provider.dll\nEXPORTS\n"'+name+b'" DATA\n')
        library = self.root / 'provider.lib'
        self.checked(['llvm-dlltool', '-m', 'arm64' if arch == 'aarch64' else 'i386:x86-64',
                      '-d', definition, '-l', library])
        return [obj, library]

    def check_runtime(self, image, name, addend):
        pe = Pe(image)
        data = pe.sections[b'.data'][1]
        begin, end = pe.integer(data)-pe.base, pe.integer(data+8)-pe.base
        self.assertEqual(bytes(pe.memory[begin:begin+12]), struct.pack('<III', 0, 0, 1))
        self.assertEqual(end-begin, 24)
        slot, site, bits = struct.unpack_from('<III', pe.memory, begin+12)
        self.assertEqual((site, bits), (data+16, 64))
        self.assertEqual(raw_imports(pe), {slot: (b'provider.dll', name)})
        pe.rebase(0x230000)
        provider = pe.base + 0x90000
        pe.memory[slot:slot+8] = provider.to_bytes(8, 'little')
        correction = pe.integer(slot) - (pe.base+slot)
        value = (pe.integer(site) + correction) % (1 << bits)
        pe.memory[site:site+8] = value.to_bytes(8, 'little')
        self.assertEqual(pe.integer(site), provider+addend)

    def test_raw_and_delimiter_identities_across_retained_edits(self):
        flags = ['/entry:entry', '/subsystem:console', '/lldmingw', '/opt:noref,noicf', '/timestamp:0']
        for arch in ['x86_64', 'aarch64']:
            for name in NAMES:
                for addend in [0, 12]:
                    with self.subTest(arch=arch, name=name, addend=addend):
                        objects = self.fixture(arch, name, addend)
                        result, image = self.link('lld-link', objects, flags, reference=True, output='reference')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.check_runtime(image, name, addend)
                        image, _ = self.compare('lld-link', objects, flags)
                        self.check_runtime(image, name, addend)

    def test_direct_iat_and_msvc_or_disabled_controls(self):
        common = ['/entry:entry', '/subsystem:console', '/opt:noref,noicf', '/timestamp:0']
        for arch in ['x86_64', 'aarch64']:
            for name in NAMES:
                with self.subTest(arch=arch, name=name):
                    objects = self.fixture(arch, name, direct=True, bounds=False)
                    for extra in [[], ['/lldmingw']]:
                        result, reference = self.link('lld-link', objects, [*common, *extra], reference=True, output='reference')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        image, _ = self.compare('lld-link', objects, [*common, *extra])
                        for path in [reference, image]:
                            self.assertEqual(list(raw_imports(Pe(path)).values()), [(b'provider.dll', name)])
                    objects = self.fixture(arch, name, bounds=False)
                    for extra in [[], ['/lldmingw', '--disable-auto-import']]:
                        old = (self.root/'out').read_bytes()
                        result, _ = self.link('lld-link', objects, [*common, *extra], warm=True)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual((self.root/'out').read_bytes(), old)
                        if not extra:
                            result, _ = self.link('lld-link', objects, common, reference=True, output='reference')
                            self.assertNotEqual(result.returncode, 0)

    def test_loader_only_raw_identities(self):
        flags = ['-m', 'i386pep', '-e', 'entry', '--disable-runtime-pseudo-reloc']
        for name in NAMES:
            objects = self.fixture('x86_64', name, bounds=False)
            image, _ = self.compare('bald', objects, flags)
            pe = Pe(image)
            data = pe.sections[b'.data'][1]
            slots = raw_imports(pe)
            self.assertEqual(slots[data], (b'provider.dll', name))
            pe.rebase(0x230000)
            provider = pe.base+0x90000
            for slot in slots:
                pe.memory[slot:slot+8] = provider.to_bytes(8, 'little')
            self.assertEqual(pe.integer(data), provider)


if __name__ == '__main__':
    unittest.main()
