#!/usr/bin/env python3
"""Reference and retained-link probes.
Usage: python3 scripts/test-correctness-last-ten-pe.py BALD
"""
import importlib.util
from pathlib import Path
import struct
import shutil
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
                        image = self.link('mixed-image-cached' if cached else 'mixed-image-fresh', [entry,mixed], *flags, '/incremental', *(['--no-fork','--threads=1'] if binary == BINARY else []), binary=binary)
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

    def test_f200_helper_kinds_decoration_and_replacement(self):
        for arch in edges.ARCHES:
            pre = '_' if arch == 'i686' else ''
            helper = '___delayLoadHelper2@8' if arch == 'i686' else '__delayLoadHelper2'
            directive, width = ('.long',4) if arch == 'i686' else ('.quad',8)
            call = 'bl' if arch == 'aarch64' else 'call'
            entry = self.entry(arch, f'{call} {pre}api\n{call} {pre}other\n')
            libs = [self.imp(pre+'api','first.dll',arch),self.imp(pre+'other','second.dll',arch)]
            for kind in ('native','alias','weak','imported','absolute','native'):
                flags = []
                inputs = [entry,*libs]
                if kind == 'imported':
                    inputs.append(self.imp(helper,'helpers.dll',arch))
                    definition = ''
                elif kind == 'absolute':
                    definition = f'.globl "{helper}"\n"{helper}"=0x401000\n'
                else:
                    target = helper if kind == 'native' else 'replacement'
                    definition = f'.text\n.globl "{target}"\n"{target}":nop\nret\n'
                    if kind == 'alias': flags = [f'/alternatename:{helper}=replacement']
                    if kind == 'weak': definition += f'.weak "{helper}"\n.set "{helper}",replacement\n'
                definition += f'.data\n{directive} "{helper}",{pre}__guard_fids_table,{pre}__guard_fids_count\n.section .gfids$y,"dr"\n.symidx "{helper}"\n'
                inputs.append(self.cc('helper-kind',definition,arch))
                guards = []
                for binary,cached in [(edges.reference_lld('lld-link'),False),(BINARY,False),(BINARY,True)]:
                    self.env['BALD_CACHE'] = str(self.root / ('helper-cache-'+arch)) if cached else '0'
                    image = self.link('helper-kinds-cached' if cached else 'helper-kinds-fresh', inputs, '/base:0x400000','/delayload:first.dll','/delayload:second.dll',
                                      '/incremental','/guard:cf',*flags,*(['--no-fork','--threads=1','--stats'] if binary == BINARY else []),binary=binary)
                    data = image.section(b'.data')
                    table = int.from_bytes(data[width:2*width],'little')-image.base
                    count = int.from_bytes(data[2*width:3*width],'little')
                    guards.append(count)
                    for index in range(count):
                        guard = edges.u32(image.bytes(table+index*4,4))
                        self.assertTrue(image.sections[b'.text'][1] <= guard < image.sections[b'.text'][1]+image.sections[b'.text'][2])
                    expected = int.from_bytes(image.section(b'.data')[:width],'little')-image.base
                    self.assertEqual(len(image.imports()),int(kind == 'imported'))
                    if kind in ('native','alias','weak'):
                        self.assertEqual(image.bytes(expected,4 if arch == 'aarch64' else 2), b'\x1f\x20\x03\xd5' if arch == 'aarch64' else b'\x90\xc3')
                    start,size = image.sections[b'.text'][1:3]
                    body = image.bytes(start,size)
                    calls = []
                    if arch == 'aarch64':
                        for i in range(8,len(body)-3,4):
                            word = edges.u32(body,i)
                            if word & 0xfc000000 == 0x94000000:
                                delta = word & 0x3ffffff
                                if delta & (1<<25): delta -= 1<<26
                                calls.append(start+i+delta*4)
                            if word & 0xfffffc1f == 0xd63f0000: # blr, preceded by adrp/add
                                page,add = struct.unpack_from('<II',body,i-8)
                                immediate = ((page>>29)&3)|(((page>>5)&0x7ffff)<<2)
                                if immediate & (1<<20): immediate -= 1<<21
                                calls.append(((start+i-8)&~4095)+(immediate<<12)+((add>>10)&0xfff))
                    else:
                        calls = [start+i+5+struct.unpack_from('<i',body,i+1)[0] for i in range(len(body)-4) if body[i] == 0xe8]
                    self.assertGreaterEqual(calls.count(expected),2,(arch,kind,calls,expected))
                    self.assertGreaterEqual(image.directory(13)[1],96)
                    # Each initial delay slot carries a relocated thunk VA.
                    rva,_ = image.directory(13)
                    for i in range(2):
                        desc = struct.unpack('<8I',image.bytes(rva+i*32,32))
                        thunk = int.from_bytes(image.bytes(desc[3],width),'little')-image.base
                        self.assertTrue(start <= thunk < start+size)
                self.assertEqual(guards[1:],guards[:1]*2,(arch,kind,guards))
        self.env['BALD_CACHE'] = '0'

    def test_f201_merged_import_debug_coordinates(self):
        for symbol in ('api', '__imp_api'):
            obj = self.entry(extra='.data\n.quad ' + symbol + '\n' + self.debug(symbol))
            for binary in (BINARY, edges.reference_lld('lld-link')):
                image, dump = self.pdb('merged-debug', [obj, self.imp()], '/merge:.rdata=.data', '/merge:.rdata=.rdata', binary=binary)
                rva = int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
                number, offset = image.coordinate(rva)
                self.assertRegex(dump, rf'`v`\s+type = .*addr = {number:04d}:{offset:04d}')

    def test_f201_synthetic_targets_across_edited_merged_pdbs(self):
        import re
        routes = set()
        for arch in edges.ARCHES:
            for symbol, definition in [
                ('api',''),('__imp_api',''),
                ('absolute','.globl absolute\nabsolute=42\n'),
                ('__ImageBase',''),
                ('local_api','.text\n.globl local_api\nlocal_api:ret\n'),
                ('api','.text\n.globl api\napi:ret\n'),
                ('__imp_api','.text\n.globl api\napi:ret\n'),
                ('typed_alias','.text\n.globl typed_target\n.def typed_target;.scl 2;.type 32;.endef\ntyped_target:ret\n.weak typed_alias\n.set typed_alias,typed_target\n'),
                ('alias_import','.weak alias_import\n.set alias_import,api\n'),
                ('alias_abs','.weak alias_abs\n.set alias_abs,absolute\n.globl absolute\nabsolute=42\n'),
                ('alias','.text\n.globl replacement\nreplacement:ret\n.weak alias\n.set alias,replacement\n'),
            ]:
                symbol = '___ImageBase' if arch == 'i686' and symbol == '__ImageBase' else symbol
                width = 4 if arch == 'i686' else 8
                directive = '.long' if width == 4 else '.quad'
                extra = self.cc('debug-provider', definition or '.text\nnop\n',arch)
                for growth,merge in [(0,False),(0,False),(1024,False),(1024,True),(0,False)]:
                    obj = self.entry(arch,extra=f'.space {growth},0x90\n.data\n{directive} {symbol}\n'+self.debug(symbol))
                    normalized = []
                    publics = []
                    for binary,cached in [(edges.reference_lld('lld-link'),False),(BINARY,False),(BINARY,True)]:
                        self.env['BALD_CACHE'] = str(self.root/('synthetic-debug-cache-'+symbol)) if cached else '0'
                        flags = ['/incremental']+(['/merge:.rdata=.data','/merge:.text=.code'] if merge else [])
                        image,dump = self.pdb('synthetic-debug-cached' if cached else 'synthetic-debug-fresh',[obj,extra]+([] if '.globl api\n' in definition else [self.imp(arch=arch)]),*flags,
                                              *(['--no-fork','--threads=1','--stats'] if binary == BINARY else []),binary=binary)
                        if cached: routes.add('patch-link' if 'patch-link:' in self.link_log else 'full/rebuild')
                        match = re.search(r'`v`\s+type = .*addr = (\d+):(\d+)',dump)
                        self.assertIsNotNone(match,dump)
                        number,offset = map(int,match.groups())
                        value = int.from_bytes(image.section(b'.data')[:width],'little')
                        public = re.search(r'`'+re.escape(symbol)+r'`\s+flags = ([^,]+), addr = (\d+):(\d+)',dump)
                        if public:
                            pflags,psection,poffset = public.groups()
                            psection,poffset = int(psection),int(poffset)
                            if symbol not in ('absolute','__ImageBase','___ImageBase','alias_abs'):
                                self.assertEqual((psection,poffset),image.coordinate(value-image.base))
                            publics.append((True,pflags))
                        else: publics.append((False,))
                        if symbol in ('absolute','__ImageBase','___ImageBase','alias_abs'):
                            normalized.append((number == len(image.sections)+1,offset))
                        else:
                            expected = image.coordinate(value-image.base)
                            self.assertEqual((number,offset),expected)
                            normalized.append(('mapped',))
                    self.assertEqual(publics[1:],publics[:1]*2,(symbol,publics))
                    self.assertEqual(normalized[1:],normalized[:1]*2,(symbol,growth,merge,normalized))
        print('F201 observed routes: '+', '.join(sorted(routes)))
        self.env['BALD_CACHE'] = '0'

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

    def test_f210_frontend_table_ownership_and_edited_exports(self):
        import os
        gnu = (os.environ.get('BALD_REFERENCE_PE_GNU_LD') or
               shutil.which('x86_64-w64-mingw32-ld') or shutil.which('ld.bfd') or shutil.which('ld'))
        if not gnu:
            self.skipTest('requires a GNU PE linker; set BALD_REFERENCE_PE_GNU_LD')
        probe = self.tool([gnu, '-V'], success=False)
        if probe.returncode or 'i386pep' not in probe.stdout:
            self.skipTest(f'{gnu} lacks GNU i386pep emulation; set BALD_REFERENCE_PE_GNU_LD')
        entry = self.entry(extra='.globl extra\nextra:ret\n')
        definition = self.root/'exports.def'; definition.write_text('EXPORTS\nentry\n')
        bald_gnu = self.root/'ld'; bald_gnu.symlink_to(BINARY)
        def names(image):
            rva,size = image.directory(0)
            directory = image.bytes(rva,40)
            count,table = struct.unpack_from('<II',directory,24)
            pointers = edges.u32(directory,32)
            result = []
            for i in range(count):
                address = edges.u32(image.bytes(pointers+4*i,4))
                text = bytearray()
                while image.bytes(address,1) != b'\0': text.extend(image.bytes(address,1)); address += 1
                result.append(text.decode())
            return result
        for auto in (False,True):
            for merge in (False,True):
                for edit,literal in enumerate((True,True,False,True)):
                    table = self.cc('export-table', '.section .edata,"dr"\n.long 0,0\n.short 0,0\n.rva dllname\n'
                                    '.long 1,1,1\n.rva funcs,names,ordinals\nfuncs:.rva entry\nnames:.rva exportname\n'
                                    f'ordinals:.short 0\ndllname:.asciz "literal.dll"\nexportname:.asciz "literal{edit}"\n')
                    inputs = [entry]+([table] if literal else [])
                    for frontend in ('msvc','gnu'):
                        observed = []
                        for reference,cached in ((True,False),(False,False),(False,True)):
                            out = self.root/('cached-exports.dll' if cached else 'fresh-exports.dll')
                            library = self.root/'edited-exports.lib'
                            if frontend == 'gnu':
                                binary = gnu if reference else str(bald_gnu)
                                args = [binary,'-m','i386pep','--dll','-e','entry','-o',out,'--out-implib',library,definition]
                                if auto: args += ['--export-all-symbols']
                            else:
                                binary = edges.reference_lld('lld-link') if reference else BINARY
                                args = [binary,'/dll','/entry:entry','/out:'+str(out),'/implib:'+str(library),'/export:entry']
                                if auto: args += ['-lldmingw']
                                if merge: args += ['/merge:.edata=.rdata']
                            if not reference: args += ['--no-fork','--threads=1','--stats']
                            self.env['BALD_CACHE'] = str(self.root/('export-cache-'+frontend)) if cached else '0'
                            self.tool([*args,*inputs])
                            image = edges.Image(out)
                            observed.append((names(image), 'entry' in self.tool(['llvm-nm',library]).stdout))
                        self.assertEqual(observed[1:],observed[:1]*2,(frontend,auto,merge,literal,observed))
                        if literal: self.assertEqual(observed[0][0],[f'literal{edit}'])
        self.env['BALD_CACHE'] = '0'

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


def load_tests(loader, tests, pattern):
    # The base classes' own tests run from their own harnesses.
    names = loader.testNamePatterns or ['*']
    return unittest.TestSuite(case(n) for case in (ImportContracts, FoldContracts) for n in case.__dict__
                              if n.startswith('test_') and any(__import__('fnmatch').fnmatch(n, p) for p in names))


if __name__ == '__main__':
    unittest.main()
