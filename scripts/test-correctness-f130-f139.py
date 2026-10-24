#!/usr/bin/env python3
"""Focused frontend and PE projection matrices for F130–F139.
Run with the production Bald binary; uses the pinned LLD and host GNU ld.
"""
import importlib.util
import itertools
import json
from pathlib import Path
import struct
import sys
import unittest

BALD = str(Path(sys.argv.pop(1)).resolve())

def load(name, filename):
    sys.argv.insert(1, BALD)
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

catalog = load('catalog', 'test-cataloged-options.py')
edges = load('edges', 'test-pe-coff-edges.py')

class Frontends(catalog.CatalogedOptions):
    def test_f130_explicit_flavor_and_program_dispatch(self):
        cases = [
            ('gnu', 'ld.lld', 'x86_64-linux-gnu', ['-e', 'entry']),
            ('link', 'lld-link', 'x86_64-windows-msvc', ['/entry:entry', '/subsystem:console']),
            ('darwin', 'ld64.lld', 'x86_64-apple-darwin', ['-arch', 'x86_64', '-platform_version', 'macos', '11', '11', '-dylib', '-e', 'entry']),
            ('wasm', 'wasm-ld', 'wasm32-unknown-unknown', ['--no-entry']),
        ]
        for flavor, program, target, flags in cases:
            source = 'int entry(void) { return 42; }' if flavor == 'wasm' else '.text\n.globl entry\nentry:ret\n'
            name = 'input.c' if flavor == 'wasm' else 'input.s'
            (self.root / name).write_text(source)
            self.run_tool(['clang', '-target', target, '-c', name, '-o', 'input.o'])
            alias = self.root / program
            if not alias.exists(): alias.symlink_to(BALD)
            output = ['/out:out'] if flavor == 'link' else ['-o', 'out']
            arguments = [*flags, *output, 'input.o']
            self.run_tool([alias, *arguments])
            expected = (self.root / 'out').read_bytes()
            for rsp in (False, True):
                (self.root / 'args.rsp').write_text(' '.join(arguments))
                tokens = ['@args.rsp'] if rsp else arguments
                self.run_tool([BALD, '-flavor', flavor, *tokens])
                self.assertEqual((self.root / 'out').read_bytes(), expected, (flavor, rsp))
            # Late/unknown flavor selectors must fail rather than silently dispatch.
            for tokens in ([*arguments, '-flavor', flavor], ['-flavor', 'unknown', *arguments]):
                ref = self.run_tool([edges.reference_lld(program), *tokens], False)
                got = self.run_tool([BALD, *tokens], False)
                self.assertEqual(got.returncode == 0, ref.returncode == 0, (flavor,tokens,ref.stderr,got.stderr))

    def test_f131_elf_output_kind_pair_and_triple_algebra(self):
        options = ['-shared', '-pie', '-no-pie', '-static', '-r']
        for reference, bald in self.elf_linkers():
            for count in (2, 3):
                for flags in itertools.product(options, repeat=count):
                    ref = self.run_tool([reference, *flags, '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', 'entry.o', '-o', 'reference'], False)
                    got = self.run_tool([bald, *flags, '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', 'entry.o', '-o', 'out'], False)
                    if ref.returncode and 'PHDR segment not covered' in ref.stderr:
                        # BFD retains its -r layout defaults after -no-pie. Its
                        # resulting default script can fail despite valid mode algebra.
                        self.assertEqual(got.returncode, 0, got.stderr)
                        self.assertEqual(struct.unpack_from('<H',(self.root/'out').read_bytes(),16)[0],3)
                        continue
                    self.assertEqual(got.returncode == 0, ref.returncode == 0, (reference, flags, ref.stderr, got.stderr))
                    if ref.returncode == 0:
                        def kind(path):
                            data = (self.root / path).read_bytes()
                            headers = self.run_tool(['readelf', '-lW', path]).stdout
                            return struct.unpack_from('<H', data, 16)[0], 'INTERP' in headers
                        self.assertEqual(kind('out'), kind('reference'), (reference, flags))

        macho = self.obj('macho-kind','.text\n.globl _entry\n_entry:ret\n','x86_64-apple-darwin')
        driver = self.root/'ld64.lld'
        if not driver.exists(): driver.symlink_to(BALD)
        for flags in itertools.product(('-dylib','-bundle'),repeat=3):
            types = []
            for binary in (edges.reference_lld('ld64.lld'),driver):
                self.run_tool([binary,'-arch','x86_64','-platform_version','macos','11','11',*flags,macho,'-o','out'])
                data = (self.root/'out').read_bytes()
                types.append(struct.unpack_from('<I',data,12)[0])
            self.assertEqual(*types,flags)

    def test_f132_three_compound_occurrences_and_response(self):
        obj = self.obj('win', '.text\n.globl entry\nentry:ret\n', 'x86_64-windows-msvc')
        groups = [('/stack:', ['0x200000,0x2000','0x300000']),
                  ('/heap:', ['0x400000,0x3000','0x500000']),
                  ('/subsystem:', ['console,10.2','windows'])]
        for prefix, values in groups:
            for sequence in itertools.product(values, repeat=3):
                options = [prefix + x for x in sequence]
                for response in (False, True):
                    (self.root / 'compound.rsp').write_text(' '.join(options))
                    tokens = ['@compound.rsp'] if response else options
                    headers = []
                    for binary in (catalog.LLD_LINK, self.root / 'lld-link'):
                        self.run_tool([binary, '/entry:entry', '/subsystem:console', '/out:out', obj, *tokens])
                        data = (self.root / 'out').read_bytes()
                        at = struct.unpack_from('<I',data,60)[0] + 24
                        headers.append((data[at+48:at+52],data[at+68:at+70],data[at+72:at+104]))
                    self.assertEqual(*headers, (prefix, sequence, response))

    def test_f132_directive_channel_precedence_and_optional_resets(self):
        groups = [('/stack:', ['0x200000,0x2000','0x300000']),
                  ('/heap:', ['0x400000,0x3000','0x500000']),
                  ('/subsystem:', ['console,10.2','windows'])]
        for prefix, values in groups:
            for sequence in itertools.product(values, repeat=3):
                directive = ' '+' '.join(prefix+value for value in sequence)
                obj = self.obj('directive','.text\n.globl entry\nentry:ret\n.section .drectve,"yn"\n.ascii '+json.dumps(directive)+'\n','x86_64-windows-msvc')
                for command_line in ([],[prefix+values[0]],[prefix+values[1]]):
                    results = []
                    for binary in (catalog.LLD_LINK,self.root/'lld-link'):
                        result = self.run_tool([binary,'/entry:entry','/subsystem:console','/out:out',*command_line,obj],False)
                        if result.returncode:
                            self.assertEqual(prefix,'/heap:',result.stderr)
                            results.append(None)
                        else:
                            data = (self.root/'out').read_bytes()
                            at = struct.unpack_from('<I',data,60)[0]+24
                            results.append((data[at+48:at+52],data[at+68:at+70],data[at+72:at+104]))
                    self.assertEqual(*results,(prefix,sequence,command_line))

    def test_f133_strip_discard_full_partial_and_warm(self):
        obj = self.obj('symbols', '.text\n.globl _start\n_start:ret\nlocal:ret\n.Ltemporary:ret\n.data\n.quad local\n.section .debug_info,"",@progbits\n.byte 0\n')
        options = ['-s','-S','-x','-X','--discard-none']
        for reference, bald in self.elf_linkers():
            for partial in (False, True):
                for flags in itertools.product(options, repeat=2):
                    base = [*(['-r'] if partial else []), *flags, obj]
                    summaries = []
                    for binary in (reference, bald):
                        self.run_tool([binary, *base, '-o', 'out'])
                        # Compare semantic symbol retention, excluding reference-specific synthetic symbols.
                        names = self.run_tool(['nm', '-a', 'out'], False).stdout
                        sections = self.run_tool(['readelf','-SW','out']).stdout
                        summaries.append(([any(line.endswith(' '+name) for line in names.splitlines()) for name in ('_start','local','.Ltemporary')], '.debug_info' in sections))
                    self.assertEqual(*summaries, (reference, partial, flags))


        # Changed strip/discard arguments must invalidate retained symbol tables.
        for binary in (self.root/'bald', self.root/'ld.lld'):
            for flags in (['-s'],['-S'],['-x'],['--discard-none'],['-s','-X']):
                args = ['--incremental','--stats','--threads=1',*flags,obj,'-o','out']
                self.env['BALD_CACHE'] = str(self.root/'strip-cache')
                self.run_tool([binary,*args])
                retained = (self.root/'out').read_bytes()
                self.env['BALD_CACHE'] = '0'
                self.run_tool([binary,*args])
                self.assertEqual((self.root/'out').read_bytes(),retained,(binary,flags))


class Pe(edges.Edges):
    def test_f134_entry_export_roots_and_order_negative_control(self):
        for arch in edges.ARCHES:
            pre = '_' if arch == 'i686' else ''
            entry = self.entry(arch)
            requested = self.cc('requested', f'.text\n.globl {pre}api\n{pre}api:ret\n.data\n.quad 0x123456789abcdef0\n', arch)
            dormant = self.cc('dormant', f'.text\n.globl {pre}unused\n{pre}unused:ret\n.data\n.quad 0x7654321012345678\n', arch)
            archive = self.root / 'roots.lib'
            if archive.exists(): archive.unlink()
            self.tool(['llvm-ar','rcs',archive,entry,requested,dormant])
            (self.root/'order').write_text('unused\napi\n')
            for export in (False,True,False,True):
                flags = ['/machine:'+{'x86_64':'x64','i686':'x86','aarch64':'arm64'}[arch],'/opt:ref','/order:@'+str(self.root/'order')]
                if export: flags += ['/export:api']
                projections = []
                for binary, cached in [(edges.reference_lld('lld-link'),False),(BALD,False),(BALD,True)]:
                    self.env['BALD_CACHE'] = str(self.root/'root-cache') if cached else '0'
                    image = self.link('root', [archive], *flags, binary=binary)
                    exports = self.tool(['llvm-readobj','--coff-exports',self.root/'root.exe']).stdout
                    projections.append((image.entry != 0,'Name: api' in exports,struct.pack('<Q',0x7654321012345678) in image.data))
                self.assertEqual(projections, [(True,export,False)]*3)
        self.env['BALD_CACHE'] = '0'

    def test_f135_archive_formats_transitive_and_duplicate_selection(self):
        entry = self.entry(extra='call provider\n')
        for name, value in [('one',11),('two',22)]:
            self.cc(name, f'.text\n.globl provider\nprovider:mov ${value},%eax\nret\n')
        for archive_format in ('gnu','bsd'):
            for thin in (False,True):
                if thin and archive_format == 'bsd': continue
                archive = self.root/'providers.lib'
                if archive.exists(): archive.unlink()
                self.tool(['llvm-ar','--format='+archive_format,'rcsT' if thin else 'rcs',archive,self.root/'two.obj',self.root/'one.obj'])
                for binary in (edges.reference_lld('lld-link'),BALD):
                    image = self.link('provider',[entry,archive],'/opt:noref',binary=binary)
                    text = image.section(b'.text')
                    self.assertIn(bytes([0xb8,22,0,0,0,0xc3]),text)
                    self.assertNotIn(bytes([0xb8,11,0,0,0,0xc3]),text)

    def test_f136_wide_bigobj_wrap_and_independent_reader(self):
        count = 32769
        table = 56 + count*40 + 6 + 10
        data = bytearray(table + 40 + 4)
        struct.pack_into('<HHHH',data,0,0,65535,2,0x8664)
        data[12:28] = bytes.fromhex('c7a1bad1eebaa94baf20faf66aa4dcb8')
        struct.pack_into('<III',data,44,count,table,2)
        for index in range(count):
            at = 56+index*40
            data[at:at+6] = b'.empty'
        at = 56+(count-1)*40
        data[at:at+8] = b'.text\0\0\0'
        raw = 56+count*40
        struct.pack_into('<III',data,at+16,6,raw,raw+6)
        struct.pack_into('<H',data,at+32,1)
        struct.pack_into('<I',data,at+36,0x60000020)
        data[raw:raw+6] = bytes.fromhex('e800000000c3')
        struct.pack_into('<IIH',data,raw+6,1,1,4)
        data[table:table+5] = b'entry'
        struct.pack_into('<i',data,table+12,count)
        data[table+18] = 2
        data[table+20] = ord('f')
        data[table+38] = 2
        struct.pack_into('<I',data,table+40,4)
        obj = self.root/'wide.obj'; obj.write_bytes(data)
        decoded = self.tool(['llvm-readobj','--symbols',obj]).stdout
        self.assertIn('(32769)',decoded)
        wrapper = self.cc('wrapper','.text\n.globl __wrap_f\n__wrap_f:mov $42,%eax\nret\n')
        for binary in (edges.reference_lld('ld.lld'),BALD):
            flags = [] if binary != BALD else ['-flavor','gnu']
            self.tool([binary,*flags,'-m','i386pep','--wrap=f','-e','entry','--subsystem','console','-o','wide.exe',obj,wrapper])
            image = edges.Image(self.root/'wide.exe')
            call = image.bytes(image.entry,5)
            self.assertEqual(call[0],0xe8)
            target = image.entry+5+struct.unpack_from('<i',call,1)[0]
            self.assertEqual(image.bytes(target,6),bytes.fromhex('b82a000000c3'))

    def test_f137_multiple_growth_insertions_preserve_trailing_raw_data(self):
        obj = self.entry(extra='.data\n.quad first_long_name,second_long_name\n.ascii "trailing sentinel"\n')
        data = bytearray(obj.read_bytes())
        count = struct.unpack_from('<H',data,2)[0]
        headers = 20+struct.unpack_from('<H',data,16)[0]
        for index in range(count):
            at = headers+40*index
            if data[at:at+8].rstrip(b'\0') == b'.data':
                size, offset = struct.unpack_from('<II',data,at+16)
                payload = data[offset:offset+size]
                struct.pack_into('<I',data,at+20,len(data))
                data.extend(payload)
                break
        else: self.fail('missing data section')
        obj.write_bytes(data)
        self.tool(['llvm-readobj','--sections','--symbols',obj])
        definitions = self.cc('definitions','.text\n.globl __wrap_first_long_name\n__wrap_first_long_name:mov $41,%eax\nret\n.globl __wrap_second_long_name\n__wrap_second_long_name:mov $42,%eax\nret\n')
        for binary in (edges.reference_lld('ld.lld'),BALD):
            flavor = ['-flavor','gnu'] if binary == BALD else []
            self.tool([binary,*flavor,'-m','i386pep','--wrap=first_long_name','--wrap=second_long_name','-e','entry','--subsystem','console','-o','trailing.exe',obj,definitions])
            image = edges.Image(self.root/'trailing.exe')
            contents = image.section(b'.data')
            self.assertEqual(contents[16:33],b'trailing sentinel')
            for index,value in enumerate((41,42)):
                target = int.from_bytes(contents[index*8:index*8+8],'little')-image.base
                self.assertEqual(image.bytes(target,6),bytes([0xb8,value,0,0,0,0xc3]))

    def test_f138_definition_kind_edits_refresh_all_image_projections(self):
        entry = self.entry(extra='.data\n.quad target\n')
        for source in ('.globl target\ntarget=0x1234\n',
                       '.data\n.globl target\ntarget:.quad 77\n',
                       '.comm target,8,3\n',
                       '.globl target\ntarget=0\n'):
            target = self.cc('target',source)
            results = []
            for binary, cached in [(edges.reference_lld('lld-link'),False),(BALD,False),(BALD,True)]:
                self.env['BALD_CACHE'] = str(self.root/'definition-cache') if cached else '0'
                image = self.link('definition',[entry,target],'/opt:icf','/opt:noref','/debug','/pdb:'+str(self.root/'out.pdb'),binary=binary)
                data = image.section(b'.data')
                pointer = int.from_bytes(data[:8],'little')
                if 'target=' in source:
                    expected = 0x1234 if '0x1234' in source else 0
                    self.assertEqual(pointer,expected)
                    results.append(('absolute',pointer))
                else:
                    self.assertGreater(pointer,image.base)
                    results.append(('section', bytes(8) if '.comm' in source else image.bytes(pointer-image.base,8)))
                pdb = self.tool(['llvm-pdbutil','dump','-publics',self.root/'out.pdb']).stdout
                self.assertEqual('`target`' in pdb, 'target=' not in source)
            self.assertEqual(results[0],results[1])
            self.assertEqual(results[1],results[2])
        self.env['BALD_CACHE'] = '0'

    def test_f139_loader_base_dependence(self):
        for arch in edges.ARCHES:
            pre = '_' if arch == 'i686' else ''
            directive, width = ('.long',4) if arch == 'i686' else ('.quad',8)
            obj = self.entry(arch, f'.data\n{directive} {pre}entry\n{directive} absolute\n{directive} {pre}__ImageBase\n.globl absolute\nabsolute=0x1234\n')
            for binary in (BALD, edges.reference_lld('lld-link')):
                image = self.link('slide', [obj], '/base:0x400000', binary=binary)
                start = image.sections[b'.data'][1]
                rva, size = image.directory(5)
                sites = {}
                end = rva + size
                while rva < end:
                    page, block = struct.unpack('<II', image.bytes(rva, 8))
                    self.assertGreaterEqual(block, 8)
                    for at in range(rva+8, rva+block, 2):
                        entry = int.from_bytes(image.bytes(at,2),'little')
                        if entry >> 12: sites[page+(entry&4095)] = entry >> 12
                    rva += block
                self.assertEqual(set(sites), {start, start+2*width}, (arch,binary,sites))
                for delta in (0x10000, 0x30000):
                    values = [int.from_bytes(image.bytes(start+i*width,width),'little') + (delta if start+i*width in sites else 0) for i in range(3)]
                    self.assertEqual(values, [image.base+image.entry+delta,0x1234,image.base+delta])

if __name__ == '__main__':
    # Run only this campaign's methods; maintained seed suites run separately.
    suite = unittest.TestSuite(cls(name) for cls in (Frontends, Pe)
                               for name in unittest.defaultTestLoader.getTestCaseNames(cls)
                               if name.startswith('test_f'))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(not result.wasSuccessful())
