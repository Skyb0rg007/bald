#!/usr/bin/env python3
"""F140–F144 production input/metadata audit, without a Windows SDK."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

# Reuse the independently decoding PE reader and command helpers.
spec = importlib.util.spec_from_file_location('pe_audit', Path(__file__).with_name('test-pe-coff-audit.py'))
pe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pe)
LLD = pe.reference_lld('lld-link')


class Sixth(pe.Linking):
    # Do not inherit the historical audit's tests into this focused matrix.
    def tool(self, args, success=True):
        result = super().tool(args, success)
        if pe.os.environ.get('BALD_AUDIT_LOG'):
            with open(pe.os.environ['BALD_AUDIT_LOG'], 'a') as log:
                log.write(' '.join(map(str,args))+'\n'+result.stderr+'\n')
        return result


for name in list(dir(Sixth)):
    if name.startswith('test_'):
        setattr(Sixth, name, None)


class Families(Sixth):
    def test_f140_names_cannot_escape_declared_tables(self):
        for big in (False, True):
            for size in range(12):
                for offset in range(13):
                    header = bytearray(56 if big else 20)
                    if big:
                        struct.pack_into('<HHHHI', header, 0, 0, 0xffff, 2, 0x8664, 0)
                        header[12:28] = bytes.fromhex('c7a1bad1eebaa94baf20faf66aa4dcb8')
                        struct.pack_into('<II', header, 48, 56, 1)
                        symbol = struct.pack('<IIIiHBB', 0, offset, 42, -1, 0, 2, 0)
                    else:
                        struct.pack_into('<HHIIIHH', header, 0, 0x8664, 0, 0, 20, 1, 0, 0)
                        symbol = struct.pack('<IIIhHBB', 0, offset, 42, -1, 0, 2, 0)
                    # A NUL beyond the declared table must not terminate its name.
                    table = struct.pack('<I', size) + b'abcdefgh' + b'\0following\0'
                    obj = self.directory / 'names.obj'
                    obj.write_bytes(header + symbol + table)
                    archive = self.directory/'names.lib'
                    self.tool(['llvm-ar','rcS',archive,obj])
                    for inputs, flags in [([obj], []), ([], ['/wholearchive:'+str(archive)])]:
                        result = self.link('bad-name', inputs, *flags, success=False)
                        self.assertNotEqual(result.returncode, 0, (big, size, offset))
                        self.assertNotIn('panicked', result.stderr)
            # Empty cvtres tables are legal when no long name is used.
            obj.write_bytes(header + b'short\0\0\0' + symbol[8:] + struct.pack('<I', 0))
            entry = self.entry()
            self.link('short', [entry, obj])
            obj.write_bytes(header + symbol[:4] + struct.pack('<I',4) + symbol[8:]
                            + struct.pack('<I',13) + b'longname\0' + b'following')
            self.link('long', [entry, obj], '/debug')

    def test_f141_exception_record_width_and_stable_sort(self):
        for arch, width in [('i686', 5), ('x86_64', 12), ('aarch64', 8)]:
            if arch == 'i686':
                payload = '.byte 9,8,7,6,5\n'
            else:
                payload = ''.join('.long ' + ','.join(map(str, [v] + [v+1]*(width//4-1))) + '\n'
                                  for v in [0x3000, 0x1000, 0x1000, 0x2000])
            obj = self.entry(arch, '.section .pdata,"dr"\n' + payload)
            expected = None
            for binary in [LLD, pe.BINARY]:
                image, _ = self.link('exception', [obj], binary=binary)
                rva, size = struct.unpack_from('<II', image.data, image.directories + 3*8)
                self.assertEqual(size, width if arch == 'i686' else 4*width)
                data = image.data[image.at(rva):image.at(rva)+size]
                if expected is None:
                    expected = data
                self.assertEqual(data, expected)
                if arch != 'i686':
                    self.assertEqual([pe.u32(data, n) for n in range(0, size, width)],
                                     [0x1000, 0x1000, 0x2000, 0x3000])

    def test_f141_cached_exception_edits_match_fresh(self):
        for arch,width in [('x86_64',12),('aarch64',8)]:
            for value in [0x3000,0x1000,0x5000]:
                payload = '.long '+','.join(map(str,[value]+[value+4]*(width//4-1)))+'\n'
                obj = self.entry(arch,'.section .pdata,"dr"\n'+payload)
                self.env['BALD_CACHE'] = str(self.directory/'cache')
                warm,_ = self.link('cached',[obj],'/incremental','/debug')
                rva,size = struct.unpack_from('<II',warm.data,warm.directories+3*8)
                warm_bytes = warm.data[warm.at(rva):warm.at(rva)+size]
                self.env['BALD_CACHE'] = '0'
                cold,_ = self.link('cold',[obj],'/incremental','/debug')
                crva,csize = struct.unpack_from('<II',cold.data,cold.directories+3*8)
                self.assertEqual(size,csize,(arch,value,warm_bytes.hex()))
                self.assertEqual(warm_bytes,cold.data[cold.at(crva):cold.at(crva)+csize])

    def test_f142_comdat_policy_matrix(self):
        for policy in ['one_only', 'discard', 'same_size', 'same_contents', 'largest']:
            for values in [(31,31), (31,73)]:
                for reverse in [False, True]:
                    objs = [self.cc(f'c{i}', f'.section .text$key,"xr",{policy},key\n'
                                    f'.globl key\nkey: .long {v}\n') for i,v in enumerate(values)]
                    if reverse:
                        objs.reverse()
                    outcomes = []
                    for binary in [LLD, pe.BINARY]:
                        r = self.link('comdat', objs, '/entry:key', '/opt:noref,noicf',
                                      success=False, binary=binary)
                        outcomes.append(r.returncode == 0)
                        if r.returncode == 0:
                            self.assertEqual(pe.Image(self.directory/'comdat.exe').section(b'.text')[:4],
                                             struct.pack('<I', values[int(reverse)]))
                    self.assertEqual(outcomes[0], outcomes[1], (policy,values))

    def test_f142_size_policy_and_eager_archive_selection(self):
        for policy,success,winner in [('same_size',False,None),('same_contents',False,None),
                                      ('largest',True,73),('discard',True,None)]:
            objs = [self.cc('size'+str(i),
                    f'.section .text$key,"xr",{policy},key\n.globl key\nkey:.long {v}\n'
                    + ('.long 0\n' if i else '')) for i,v in enumerate([31,73])]
            for reverse in [False,True]:
                ordered = objs[::-1] if reverse else objs
                archive = self.directory/'selection.lib'
                archive.unlink(missing_ok=True)
                self.tool(['llvm-ar','rcs',archive,*ordered])
                for binary in [LLD,pe.BINARY]:
                    r = self.link('size',[], '/wholearchive:'+str(archive), '/entry:key',
                                  '/opt:noref,noicf', success=False, binary=binary)
                    self.assertEqual(r.returncode==0,success,r.stderr)
                    if success:
                        expected = winner if winner else (73 if reverse else 31)
                        self.assertEqual(pe.u32(pe.Image(self.directory/'size.exe').data,pe.Image(self.directory/'size.exe').at(pe.Image(self.directory/'size.exe').entry)),expected,(policy,reverse,str(binary)))

    def test_f142_equal_bytes_different_relocation_targets(self):
        # EXACT_MATCH follows lld-link's byte policy; relocation identities
        # alone do not make equal raw section bytes conflict.
        entry = self.entry(extra='.data\n.globl left,right\nleft:.long 11\nright:.long 22\n')
        for policy in ['discard','same_contents','largest']:
            objs = [self.cc('rel'+str(i),
                    f'.section .rdata$key,"dr",{policy},key\n.globl key\nkey:.quad {target}\n')
                    for i,target in enumerate(['left','right'])]
            for reverse in [False,True]:
                ordered = objs[::-1] if reverse else objs
                for binary in [LLD,pe.BINARY]:
                    image,_ = self.link('relocations',[entry,*ordered],'/opt:noref,noicf',binary=binary)
                    pointer = struct.unpack_from('<Q',image.section(b'.rdata'))[0]
                    self.assertEqual(pe.u32(image.data,image.at(pointer-image.base)),22 if reverse else 11)

    def test_f143_tls_truncation_cannot_borrow_next_contribution(self):
        for arch, size, name in [('i686',24,'__tls_used'), ('x86_64',40,'_tls_used'),
                                 ('aarch64',40,'_tls_used')]:
            for length in range(size+1):
                obj = self.entry(arch, f'.section .rdata$A,"dr"\n.globl {name}\n{name}:\n'
                                 f'.zero {length}\n.section .rdata$B,"dr"\n.zero 64\n')
                result = self.link('tls', [obj], success=False)
                self.assertEqual(result.returncode == 0, length == size, (arch,length,result.stderr))
                if length == size:
                    image = pe.Image(self.directory/'tls.exe')
                    rva,n = struct.unpack_from('<II', image.data, image.directories+9*8)
                    self.assertEqual(n,size)
                    self.assertEqual(image.data[image.at(rva):image.at(rva)+size], bytes(size))

    def test_f143_valid_template_index_and_callback_coordinates(self):
        for arch in pe.ARCHES:
            narrow = arch == 'i686'
            directive = '.long' if narrow else '.quad'
            tls = '__tls_used' if narrow else '_tls_used'
            entry = '_entry' if narrow else 'entry'
            obj = self.entry(arch,
                '.section .tls$A,"dw"\nstart:.long 0x12345678\nend:\n'
                '.data\nindex:.long 0\n'
                '.section .rdata,"dr"\n'
                f'callbacks:{directive} {entry},0\n.globl {tls}\n{tls}:\n'
                + ''.join(f'{directive} {n}\n' for n in ['start','end','index','callbacks'])
                + '.long 0,0\n')
            for binary in [LLD,pe.BINARY]:
                image,_ = self.link('valid-tls',[obj],binary=binary)
                rva,size = struct.unpack_from('<II',image.data,image.directories+9*8)
                self.assertEqual(size,24 if narrow else 40)
                start,end,index,callbacks = struct.unpack_from('<'+('IIII' if narrow else 'QQQQ'),
                                                               image.data,image.at(rva))
                self.assertEqual(end-start,4)
                self.assertEqual(pe.u32(image.data,image.at(start-image.base)),0x12345678)
                self.assertEqual(pe.u32(image.data,image.at(index-image.base)),0)
                words = struct.unpack_from('<'+('II' if narrow else 'QQ'),image.data,
                                           image.at(callbacks-image.base))
                self.assertEqual(words,(image.base+image.entry,0))

    def test_f144_mismatch_scope_and_key_value_identity(self):
        for arch in pe.ARCHES:
            entry = self.entry(arch, '.section .drectve,"yn"\n.ascii " /FAILIFMISMATCH:mode=one"\n')
            provider = self.cc('provider', '.text\n.globl demanded\ndemanded:ret\n'
                               '.section .drectve,"yn"\n.ascii " /FAILIFMISMATCH:mode=two"\n', arch)
            archive = self.directory/'provider.lib'
            self.tool(['llvm-ar','rcs',archive,provider])
            for binary in [LLD,pe.BINARY]:
                for flags, success in [([],True), (['/include:demanded'],False),
                                       (['/failifmismatch:mode=one'],True),
                                       (['/failifmismatch:mode=two'],False)]:
                    r = self.link('mismatch',[entry,archive],*flags,success=False,binary=binary)
                    self.assertEqual(r.returncode == 0,success,r.stderr)
                    if not success:
                        self.assertIn('mode',r.stderr)
                        self.assertIn('one',r.stderr)
                        self.assertIn('two',r.stderr)

    def test_f144_quoted_values_and_lto_selected_member(self):
        for mode in ['-flto','-flto=thin']:
            bitcodes = []
            for name,value in [('entry','one=tail'),('provider','two=tail')]:
                source = self.directory/(name+'.c')
                source.write_text(f'#pragma detect_mismatch("mode", "{value}")\n'
                                  f'int {name}(void){{return 42;}}\n')
                obj = source.with_suffix('.bc')
                self.tool(['clang','-target','x86_64-windows-msvc',mode,'-c',source,'-o',obj])
                bitcodes.append(obj)
            archive = self.directory/'lto.lib'
            archive.unlink(missing_ok=True)
            self.tool(['llvm-ar','rcs',archive,bitcodes[1]])
            for binary in [LLD,pe.BINARY]:
                for demanded in [False,True]:
                    flags = ['/include:provider'] if demanded else []
                    result = self.link('lto',[bitcodes[0],archive],*flags,success=False,binary=binary)
                    self.assertEqual(result.returncode==0,not demanded,result.stderr)
                    if demanded:
                        self.assertIn('one=tail',result.stderr)
                        self.assertIn('two=tail',result.stderr)


if __name__ == '__main__':
    unittest.main()
