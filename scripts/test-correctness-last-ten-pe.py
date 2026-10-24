#!/usr/bin/env python3
"""F199/F200/F201/F203/F210 reference and retained-link probes.
Usage: python3 scripts/test-correctness-last-ten-pe.py BALD
"""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())

def load(name, filename):
    sys.argv.insert(1, BINARY)
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

edges = load('edges', 'test-pe-coff-edges.py')
symbols = load('symbols', 'test-pe-coff-symbol-audit.py')

class ImportContracts(edges.Edges):
    def test_f199_wholearchive_kind_scope_and_gc(self):
        for arch in edges.ARCHES:
            for kind in (0, 1, 2):
                pre = '_' if arch == 'i686' else ''
                name = pre + 'api'
                for binary in (BINARY, edges.reference_lld('lld-link')):
                    entry = self.entry(arch)
                    one = self.imp(name, 'one.dll', arch, kind)
                    two = self.imp(name, 'two.dll', arch, kind)
                    for scope in ('/wholearchive', '/wholearchive:' + str(one)):
                        for gc in ('/opt:ref', '/opt:noref'):
                            image = self.link('eager', [entry, one], scope, gc, binary=binary)
                            self.assertEqual(len(image.imports()), int(gc == '/opt:noref'))
                    duplicate = self.link('duplicate', [entry, one, two], '/wholearchive', '/opt:ref', binary=binary, success=False)
                    self.assertNotEqual(duplicate.returncode, 0)
                    self.assertIn('duplicate', duplicate.stderr.lower())

    def test_f199_mixed_lto_archive_and_warm_policy(self):
        for arch in edges.ARCHES:
            pre = '_' if arch == 'i686' else ''
            width = 4 if arch == 'i686' else 8
            directive = '.long' if width == 4 else '.quad'
            entry = self.entry(arch, f'.data\n{directive} {pre}ir_value,{pre}native_value\n')
            native = self.cc('native', f'.text\n.globl {pre}native_value\n{pre}native_value:ret\n', arch)
            source = self.root / 'ir.c'
            source.write_text('int ir_value(void) { return 42; }')
            for lto in ('full','thin'):
                ir = self.root / 'ir.obj'
                self.tool(['clang','-target',arch+'-windows-msvc','-O2','-flto='+lto,'-c',source,'-o',ir])
                short = self.imp(pre+'api', 'mixed.dll', arch).with_suffix('.obj')
                mixed = self.root / 'mixed.lib'
                if mixed.exists(): mixed.unlink()
                self.tool(['llvm-ar','rcs',mixed,native,ir,short])
                for whole, gc in [(False,True),(True,False),(True,True),(False,False),(True,False)]:
                    flags = (['/wholearchive:'+str(mixed)] if whole else []) + ['/opt:ref' if gc else '/opt:noref']
                    counts = []
                    for binary, cached in [(edges.reference_lld('lld-link'),False),(BINARY,False),(BINARY,True)]:
                        self.env['BALD_CACHE'] = str(self.root / ('mixed-cache-'+arch+'-'+lto)) if cached else '0'
                        image = self.link('mixed-image', [entry,mixed], *flags, '/incremental', *(['--no-fork','--threads=1'] if binary == BINARY else []), binary=binary)
                        counts.append(len(image.imports()))
                        data = image.section(b'.data')
                        for pointer in struct.unpack('<2I' if width == 4 else '<2Q',data[:2*width]):
                            self.assertGreater(pointer-image.base,0)
                    self.assertEqual(counts,[int(whole and not gc)]*3)
        self.env['BALD_CACHE'] = '0'

    def test_f200_absolute_and_alias_delay_helpers(self):
        obj = self.entry(extra='call api\ncall unused\n')
        for definition, flags in [
            ('.globl __delayLoadHelper2\n__delayLoadHelper2=0x401000\n', []),
            ('.text\n.globl replacement\nreplacement:ret\n.data\n.quad replacement\n', ['/alternatename:__delayLoadHelper2=replacement']),
        ]:
            helper = self.cc('helper', definition)
            for binary in (BINARY, edges.reference_lld('lld-link')):
                image = self.link('delay-helper', [obj, helper, self.imp(dll='a.dll'), self.imp('unused', 'b.dll')],
                                  '/base:0x400000', '/delayload:a.dll', '/delayload:b.dll', *flags, binary=binary)
                self.assertGreater(image.directory(13)[1], 0)
                # Decode each direct call in the generated delay thunk range.
                start, size = image.sections[b'.text'][1:3]
                body = image.bytes(start, size)
                calls = [start + i + 5 + struct.unpack_from('<i', body, i + 1)[0]
                         for i in range(len(body) - 4) if body[i] == 0xe8]
                expected = 0x1000 if not flags else int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
                self.assertIn(expected, calls)

    def test_f201_merged_import_debug_coordinates(self):
        for symbol in ('api', '__imp_api'):
            obj = self.entry(extra='.data\n.quad ' + symbol + '\n' + self.debug(symbol))
            for binary in (BINARY, edges.reference_lld('lld-link')):
                image, dump = self.pdb('merged-debug', [obj, self.imp()], '/merge:.rdata=.data', '/merge:.rdata=.rdata', binary=binary)
                rva = int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
                number, offset = image.coordinate(rva)
                self.assertRegex(dump, rf'`v`\s+type = .*addr = {number:04d}:{offset:04d}')

    def test_f210_literal_export_directory_overrides_requests(self):
        # An ordinary .exp-style input, containing a complete export table.
        table = self.cc('literal-exports', '.section .edata,"dr"\n'
                        '.long 0,0\n.short 0,0\n.rva dllname\n.long 1,1,1\n.rva funcs,names,ordinals\n'
                        'funcs:.rva entry\nnames:.rva exportname\nordinals:.short 0\n'
                        'dllname:.asciz "literal.dll"\nexportname:.asciz "literal"\n')
        for merge in ([], ['/merge:.edata=.rdata'], ['/merge:.edata=.text']):
            for binary in (BINARY, edges.reference_lld('lld-link')):
                image = self.link('literal', [self.entry(), table], '/export:entry', '/implib:literal.lib', *merge, binary=binary)
                rva, size = image.directory(0)
                self.assertGreater(size, 0)
                directory = image.bytes(rva, 40)
                names = edges.u32(directory, 32)
                name = edges.u32(image.bytes(names, 4))
                self.assertEqual(image.bytes(name, 8), b'literal\0')
                dump = self.tool(['llvm-nm', 'literal.lib']).stdout
                # Record the frontend's policy: literal tables own the directory,
                # explicit requests still drive import-library production.
                self.assertIn('entry', dump)

class FoldContracts(symbols.CoffSymbols):
    def test_f203_interior_symbols_and_warm_alignment_changes(self):
        for alignments in [(1, 64), (64, 1), (4, 128), (128, 4)]:
            objects = [self.entry]
            for i, alignment in enumerate(alignments):
                aux = bytearray(18)
                struct.pack_into('<I', aux, 0, 3)
                aux[14] = 2
                chars = (symbols.TEXT & ~0xf00000) | (alignment.bit_length() << 20) | 0x1000
                objects.append(self.object(f'fold{i}', [('.text$f', b'\x90\x90\xc3', chars, [])],
                                           [('.text', 0, 1, 3, aux), (f'f{i}', 0, 1, 2), (f'inside{i}', 1, 1, 2)]))
            refs = self.object('refs', [('.rdata', bytes(32), symbols.READ,
                                        [(8*i, i, 1) for i in range(4)])],
                               [(name, 0, 0, 2) for name in ('f0', 'f1', 'inside0', 'inside1')])
            for reference in (False, True):
                image = self.link([*objects, refs], ['/opt:icf'], reference=reference)
                a,b,c,d = struct.unpack('<4Q', image.sections['.rdata'][1][:32])
                self.assertEqual((a,b,c,d), (a,a,a+1,a+1))
                self.assertEqual(a % max(alignments), 0)
            self.link([*objects, refs], ['/opt:icf', '/incremental'], cache=True)

    def test_f203_relocation_equivalence_association_and_member_edits(self):
        target = self.object('target', [('.data',b'\x2a',symbols.DATA,[])], [('target',0,1,2)])
        def member(i, alignment, associated):
            aux = bytearray(18); struct.pack_into('<I',aux,0,16); struct.pack_into('<H',aux,12,1); aux[14] = 2
            assoc = bytearray(18); struct.pack_into('<I',assoc,0,8); struct.pack_into('<H',assoc,12,1); assoc[14] = 5
            chars = (symbols.TEXT & ~0xf00000) | (alignment.bit_length()<<20) | 0x1000
            return self.object(f'equiv{i}', [('.text$f',b'\x90'*8+bytes(8),chars,[(8,4,1)])]+([('.rdata$a',b'assoc!!!',symbols.READ|0x1000,[])] if associated else []),
                               [('.text$f',0,1,3,aux),(f'f{i}',0,1,2),(f'inside{i}',1,1,2),
                                ('target',0,0,2)]+([('.rdata$a',0,2,3,assoc)] if associated else []))
        refs = self.object('equiv-refs',[('.rdata',bytes(32),symbols.READ,[(8*i,i,1) for i in range(4)])],
                           [(name,0,0,2) for name in ('f0','f1','inside0','inside1')])
        for section_align in (512,4096):
            for associated,aligns in [(a,b) for a in (False,True) for b in ((1,64),(64,1),(16,16))]:
                a,b = member(0,aligns[0],associated),member(1,aligns[1],associated)
                extra = member(2,256,associated)
                for included in (False,True,False):
                    inputs = [self.entry,target,a,b,refs]+([extra] if included else [])
                    for reference,cached in ((True,False),(False,False),(False,True)):
                        image = self.link(inputs,['/opt:icf','/incremental',f'/align:{section_align}','/merge:.text=.code'],reference=reference,cache=cached)
                        first,second,inside0,inside1 = struct.unpack('<4Q',image.sections['.rdata'][1][:32])
                        self.assertEqual((inside0,inside1),(first+1,second+1))
                        if not associated:
                            self.assertEqual(first,second)
                            self.assertEqual(first % max(*aligns,256 if included else 1),0)
                        else:
                            self.assertEqual(first % aligns[0],0)
                            self.assertEqual(second % aligns[1],0)
                        rva,code = image.sections['.code']
                        for pointer in (first,second):
                            at = pointer-image.base-rva
                            self.assertEqual(code[at:at+8],b'\x90'*8)
                            self.assertEqual(struct.unpack_from('<Q',code,at+8)[0],image.address('.data'))


if __name__ == '__main__':
    unittest.main()
