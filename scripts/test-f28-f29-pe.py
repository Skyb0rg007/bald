#!/usr/bin/env python3
"""PE name and runtime-list identity checks, decoded without a Windows SDK."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld
from script_support import load_script

BINARY = Path(sys.argv[1]).resolve()
base = load_script('test-pe-coff-audit.py', 'f28_pe_base')


class Identity(base.Linking):
    def test_f28_sparse_aliases_and_import_consumers(self):
        for arch in ('x86_64', 'i686'):
            prefix = '_' if arch == 'i686' else ''
            provider = self.cc('provider', '.text\n.globl '+prefix+'impl\n'+prefix+'impl: mov $37,%eax\nret\n', arch)
            requests = ['  alpha=impl @3', '  zebra=impl @19', '  hidden=impl @29 NONAME',
                        '  "semi;colon"=impl @31', '  "white space"=impl @37']
            for reverse in (False, True):
                definition = self.directory / 'identity.def'
                definition.write_text('LIBRARY "identity.dll"\nEXPORTS\n' + '\n'.join(requests[::-1] if reverse else requests)+'\n')
                snapshots = []
                for i, binary in enumerate((reference_lld('lld-link'), BINARY)):
                    lib = self.directory / f'identity{i}.lib'
                    image, _ = self.link('identity', [provider, self.entry(arch)], '/dll', '/noentry',
                                        '/def:'+str(definition), '/implib:'+str(lib), binary=binary)
                    at = image.at(base.u32(image.data, image.directories))
                    first, count, named, eat, names, ordinals = struct.unpack_from('<IIIIII', image.data, at+16)
                    self.assertEqual((first, count, named), (3, 35, 4))
                    table = image.at(eat)
                    pointers = [base.u32(image.data, table+4*j) for j in range(count)]
                    exports = []
                    for j in range(named):
                        start = image.at(base.u32(image.data, image.at(names)+4*j))
                        name = image.data[start:image.data.index(0,start)].decode()
                        ordinal = base.u16(image.data, image.at(ordinals)+2*j)+first
                        exports.append((name, ordinal))
                    self.assertEqual(exports, [('alpha',3),('semi;colon',31),('white space',37),('zebra',19)])
                    self.assertEqual(sum(bool(x) for x in pointers), 5)
                    self.assertEqual(len(set(x for x in pointers if x)), 1)
                    snapshots.append(exports)
                    caller = self.cc('caller', '.text\n.globl '+prefix+'entry\n'+prefix+'entry: call '+prefix+'alpha\nret\n', arch)
                    consumer, _ = self.link('consumer', [caller, lib], '/entry:entry', binary=binary)
                    # Decode the final import, not just successful symbol resolution.
                    imports = self.tool(['llvm-readobj', '--coff-imports', self.directory/'consumer.exe']).stdout
                    self.assertIn('Name: identity.dll', imports)
                    self.assertIn('Symbol: alpha', imports)
                self.assertEqual(*snapshots)

    def test_f29_complete_runtime_lists_and_edits(self):
        for arch, prefix, directive, width in [('x86_64','','.quad',8), ('i686','_','.long',4)]:
            root = self.cc('root', '.text\n.globl '+prefix+'entry\n'+prefix+'entry: ret\n'
                '.data\n'+directive+' '+prefix+'__CTOR_LIST__, '+prefix+'__DTOR_LIST__\n', arch)
            fallback = self.cc('fallback', '.bss\n.globl '+prefix+'__CTOR_LIST__, '+prefix+'__DTOR_LIST__\n'+prefix+'__CTOR_LIST__: .zero '+str(width)+'\n'+prefix+'__DTOR_LIST__: .zero '+str(width)+'\n', arch)
            for count in (3, 1, 0, 2):
                source = '.text\n'
                for i in range(count):
                    source += f'.globl {prefix}f{i}\n{prefix}f{i}: ret\n'
                for section in ('.ctors', '.dtors'):
                    source += f'.section {section},"dw"\n'
                    source += ''.join(f'{directive} {prefix}f{i}\n' for i in range(count))
                members = self.cc('members', source, arch)
                for binary in (reference_lld('lld-link'), BINARY):
                    image, _ = self.link('lists', [root, fallback, members], '-lldmingw',
                                         '/entry:entry', '/opt:noref', binary=binary)
                    if binary == BINARY:
                        cached = self.directory/'lists.cache'
                        self.env['BALD_CACHE'] = str(cached)
                        image, stats = self.link('lists', [root, fallback, members], '-lldmingw',
                                                '/entry:entry', '/opt:noref', '--stats', binary=binary)
                        warm = (self.directory/'lists.exe').read_bytes()
                        self.env['BALD_CACHE'] = 'off'
                        image, _ = self.link('lists', [root, fallback, members], '-lldmingw',
                                             '/entry:entry', '/opt:noref', binary=binary)
                        self.assertEqual(warm, (self.directory/'lists.exe').read_bytes())
                    data = image.sections[b'.data']
                    # CoffAudit sections store (RVA, file offset, virtual size, raw size).
                    start = image.at(data[0])
                    for offset in (0,width):
                        address = int.from_bytes(image.data[start+offset:start+offset+width],'little')
                        at = image.at(address-image.base)
                        words = [int.from_bytes(image.data[at+j*width:at+(j+1)*width],'little') for j in range(count+2)]
                        self.assertEqual(words[0], (1 << (8*width))-1)
                        self.assertEqual(words[-1], 0)
                        self.assertEqual(len(set(words[1:-1])),count)
                        for address in words[1:-1]:
                            self.assertEqual(image.data[image.at(address-image.base)], 0xc3)

    def test_f29_associative_owners_preserve_equal_entries(self):
        root = self.cc('assoc-root', '.text\n.globl entry\nentry: ret\n.data\n.quad __CTOR_LIST__, __DTOR_LIST__\n')
        objects = []
        for name in ('one','two'):
            objects.append(self.cc('assoc-'+name, f'.section .text${name},"xr",discard,{name}\n'
                f'.globl {name}\n{name}: ret\n.section .ctors,"dw",associative,{name}\n.quad entry\n'
                f'.section .dtors,"dw",associative,{name}\n.quad entry\n'))
        replacement = self.cc('replacement', '.section .text$one,"xr",discard,one\n.globl one\none: nop\nret\n'
                '.section .ctors,"dw",associative,one\n.quad entry\n'
                '.section .dtors,"dw",associative,one\n.quad entry\n')
        for inputs in (objects, [replacement,*objects], [objects[1]], objects):
            for binary in (reference_lld('lld-link'),BINARY):
                self.env['BALD_CACHE'] = str(self.directory/'assoc.cache') if binary == BINARY else 'off'
                image,_ = self.link('assoc',[root,*inputs],'-lldmingw','/opt:noref',binary=binary)
                count = 1 if len(inputs)==1 else 2
                start = image.at(image.sections[b'.data'][0])
                for offset in (0,8):
                    address = struct.unpack_from('<Q',image.data,start+offset)[0]
                    at = image.at(address-image.base)
                    words = struct.unpack_from('<'+'Q'*(count+2),image.data,at)
                    self.assertEqual(words[0],(1<<64)-1)
                    self.assertEqual(words[-1],0)
                    self.assertEqual(len(set(words[1:-1])),1)
                self.env['BALD_CACHE']='off'
                if binary == BINARY:
                    warm = image.data
                    fresh,_ = self.link('assoc',[root,*inputs],'-lldmingw','/opt:noref',binary=binary)
                    self.assertEqual(warm,fresh.data)



if __name__ == '__main__':
    unittest.main()
