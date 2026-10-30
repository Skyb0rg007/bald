#!/usr/bin/env python3
"""Focused PE regressions for the frozen F1636-F1647 campaign."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()

class PeFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = dict(os.environ, BALD_CACHE='0')
        self.linker = self.root / 'lld-link'
        self.linker.symlink_to(BINARY)
        self.gnu = self.root / 'x86_64-w64-mingw32-ld'
        self.gnu.symlink_to(os.environ.get("THIRD_DOZEN_GNU_REFERENCE", BINARY))

    def run_tool(self, args):
        result = subprocess.run(list(map(str, args)), env=self.env, cwd=self.root,
                                capture_output=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result

    def obj(self, extra=''):
        source = self.root / 'a.s'
        source.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n' + extra)
        obj = source.with_suffix('.o')
        self.run_tool(['clang', '-target', 'x86_64-windows-gnu', '-c', source, '-o', obj])
        return obj

    def image(self, linker, args):
        output = self.root / 'out.exe'
        self.run_tool([linker, *args, '-o', output] if linker == self.gnu else
                      [linker, *args, '/out:' + str(output)])
        data = output.read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        return data, pe

class PeRepairs(PeFixture):
    def test_f1638_empty_archive(self):
        archive = self.root / 'empty.a'
        archive.write_bytes(b'!<arch>\n')
        self.image(self.gnu, [archive])
        self.image(self.gnu, ['--disable-stdcall-fixup', archive])

    def test_f1639_compatibility_flags(self):
        obj = self.obj()
        base, _ = self.image(self.gnu, [obj])
        for flag in ['--support-old-code', '--enable-extra-pe-debug', '--enable-extra-pep-debug']:
            if os.environ.get('THIRD_DOZEN_GNU_REFERENCE') and flag == '--enable-extra-pe-debug':
                continue  # i386 spelling: x86-64 GNU accepts only pep-debug
            actual, _ = self.image(self.gnu, [flag, obj])
            self.assertEqual(actual, base)

    def test_f1642_small_alignment_preserves_payloads(self):
        obj = self.obj('.data\n.quad 0x1111111111111111\n.quad mainCRTStartup\n.section .rdata,"dr"\n.quad 0x2222222222222222\n.section .zz,"dr"\n.quad 0x3333333333333333\n')
        for align in [16, 128, 512, 4096]:
            for linker in [self.linker, reference_lld('lld-link'), self.gnu]:
                flags = ['--section-alignment',str(align),obj] if linker == self.gnu else ['/entry:mainCRTStartup','/subsystem:console',f'/align:{align}',obj]
                data, pe = self.image(linker, flags)
                start = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
                ranges = []
                for i in range(struct.unpack_from('<H', data, pe + 6)[0]):
                    at = start + 40*i
                    name = data[at:at+8].rstrip(b'\0')
                    size, offset = struct.unpack_from('<II', data, at+16)
                    if size:
                        self.assertEqual(offset % 512, 0)
                        ranges.append((offset, offset+size))
                    if name in [b'.data', b'.rdata', b'.zz']:
                        value = {b'.data':0x11, b'.rdata':0x22, b'.zz':0x33}[name]
                        self.assertEqual(data[offset:offset+8], bytes([value])*8)
                ranges.sort()
                self.assertTrue(all(a[1] <= b[0] for a,b in zip(ranges, ranges[1:])))

    def test_f1643_gnu_omits_load_config(self):
        obj = self.obj('.section .rdata,"dr"\n.globl _load_config_used\n.p2align 3\n_load_config_used: .long 0x94\n.fill 0x90,1,0\n')
        data, pe = self.image(self.gnu, [obj])
        self.assertEqual(struct.unpack_from('<II', data, pe+24+112+10*8), (0,0))

    def test_f1644_gnu_exports_use_symbol_type(self):
        obj = self.obj('.globl untyped\nuntyped: ret\n.data\n.globl typed\n.def typed; .scl 2; .type 32; .endef\ntyped: .quad 0\n')
        definition = self.root / 'out.def'
        self.image(self.gnu, [obj, '--shared', '--export-all-symbols', '--output-def', definition])
        lines = definition.read_text().splitlines()
        self.assertTrue(any('untyped' in line and 'DATA' in line for line in lines), lines)
        self.assertTrue(any('typed ' in line and 'untyped' not in line and 'DATA' not in line for line in lines), lines)

    def test_f1640_compat_import_slots(self):
        obj = self.obj('.globl f\n.def f; .scl 2; .type 32; .endef\nf: ret\n')
        library = self.root / 'compat.a'
        self.image(self.gnu, [obj, '--shared', '--export-all-symbols', '--compat-implib', '--out-implib', library])
        names = self.run_tool(['llvm-nm', library]).stdout.decode()
        self.assertIn('___imp_f', names)
        self.assertIn('__imp_f', names)
        consumer = self.obj('.data\n.quad __imp_f, ___imp_f\n')
        data, pe = self.image(self.gnu, [consumer, library])
        start = pe+24+struct.unpack_from('<H', data, pe+20)[0]
        for i in range(struct.unpack_from('<H',data,pe+6)[0]):
            at = start+40*i
            if data[at:at+8].rstrip(b'\0') == b'.data':
                offset = struct.unpack_from('<I',data,at+20)[0]
                a,b = struct.unpack_from('<QQ',data,offset)
                self.assertNotEqual(a,0)
                self.assertEqual(a,b)
                break
        else: self.fail('missing consumer data')

    def test_f1641_underscore_entry_and_exports(self):
        obj = self.obj('.globl _mainCRTStartup, _f\n_mainCRTStartup: mov $4,%eax; ret\n.def _f; .scl 2; .type 32; .endef\n_f: ret\n')
        data, pe = self.image(self.gnu, ['--leading-underscore', obj])
        entry = struct.unpack_from('<I',data,pe+24+16)[0]
        start = pe+24+struct.unpack_from('<H',data,pe+20)[0]
        for i in range(struct.unpack_from('<H',data,pe+6)[0]):
            at = start+40*i
            size,rva,raw,offset = struct.unpack_from('<IIII',data,at+8)
            if rva <= entry < rva+size:
                self.assertEqual(data[offset+entry-rva:offset+entry-rva+5], bytes.fromhex('b804000000'))
                break
        else: self.fail('entry not mapped')
        definition = self.root / 'under.def'
        library = self.root / 'under.a'
        self.image(self.gnu, ['--leading-underscore', '--shared', '--export-all-symbols', '--output-def', definition, '--out-implib', library, obj])
        self.assertTrue(any(line.strip().startswith('f @') for line in definition.read_text().splitlines()))
        self.assertIn(' _f', self.run_tool(['llvm-nm',library]).stdout.decode())

    def test_f1641_retained_prefix_edits_and_archives(self):
        self.env['BALD_CACHE']=str(self.root/'prefix-cache')
        obj=self.obj('.globl _mainCRTStartup\n_mainCRTStartup: mov $4,%eax; ret\n')
        for extra,expected in [([],b'\xc3'),(['--leading-underscore'],bytes.fromhex('b804000000')),(['--no-leading-underscore'],b'\xc3')]:
            data,pe=self.image(self.gnu,[*([] if os.environ.get('THIRD_DOZEN_GNU_REFERENCE') else ['--incremental']),*extra,obj])
            entry=struct.unpack_from('<I',data,pe+40)[0]
            start=pe+24+struct.unpack_from('<H',data,pe+20)[0]
            for i in range(struct.unpack_from('<H',data,pe+6)[0]):
                size,rva,raw,off=struct.unpack_from('<IIII',data,start+40*i+8)
                if rva<=entry<rva+size:
                    self.assertEqual(data[off+entry-rva:off+entry-rva+len(expected)],expected)
                    break
            else:self.fail('unmapped entry')
        library=self.root/'entry.a';self.run_tool(['llvm-ar','rcs',library,obj])
        self.image(self.gnu,['--leading-underscore',library])

    def test_f1641_synthesized_c_names_and_imports(self):
        obj=self.obj('.globl _mainCRTStartup\n_mainCRTStartup: ret\n.data\n.quad ___ImageBase, ___CTOR_LIST__, ___DTOR_LIST__\n')
        self.image(self.gnu,['--leading-underscore',obj])
        obj=self.obj('.globl _f, _mainCRTStartup\n_mainCRTStartup: ret\n.def _f; .scl 2; .type 32; .endef\n_f: ret\n')
        library=self.root/'under.a'
        self.image(self.gnu,['--leading-underscore','--shared','--export-all-symbols','--out-implib',library,obj])
        consumer=self.obj('.text\ncall _f\n')
        self.image(self.gnu,[consumer,library])

    def test_f1647_gnu_ignores_msvc_directives(self):
        for directive in ['/merge:.data=.text','-merge:.data=.text','/section:.data,RWE','/include:unused','/alternatename:bar=mainCRTStartup']:
            obj = self.obj('.data\n.quad 0x1111111111111111\n.section .drectve,"yn"\n.ascii " '+directive+'"\n')
            data,pe = self.image(self.gnu,[obj])
            start=pe+24+struct.unpack_from('<H',data,pe+20)[0]
            sections={data[start+40*i:start+40*i+8].rstrip(b'\0'):start+40*i for i in range(struct.unpack_from('<H',data,pe+6)[0])}
            self.assertIn(b'.data',sections)
            self.assertEqual(struct.unpack_from('<I',data,sections[b'.data']+36)[0] & 0x20000000,0)
        for spelling in ['/EXPORT:foo','/export:foo','-EXPORT:foo','-export:foo']:
            obj=self.obj('.globl foo\nfoo: ret\n.section .drectve,"yn"\n.ascii " '+spelling+'"\n')
            data,pe=self.image(self.gnu,[obj,'--shared','--exclude-all-symbols'])
            rva,size=struct.unpack_from('<II',data,pe+24+112)
            self.assertEqual(bool(rva and size),spelling == '-export:foo', spelling)

    def test_f1647_ignored_directives_do_not_extract_or_resolve(self):
        import shutil
        member=self.obj('.globl unused\nunused: mov $9,%eax; ret\n')
        saved=self.root/'unused.o';shutil.copyfile(member,saved)
        archive=self.root/'unused.a'
        self.run_tool(['llvm-ar','rcs',archive,saved])
        obj=self.obj('.section .drectve,"yn"\n.ascii " /include:unused"\n')
        self.image(self.gnu,[obj,archive])
        names=self.run_tool(['llvm-nm',self.root/'out.exe']).stdout
        self.assertNotIn(b' unused',names)
        obj=self.obj('.text\ncall bar\n.section .drectve,"yn"\n.ascii " /alternatename:bar=mainCRTStartup"\n')
        output=self.root/'refused.exe'
        result=subprocess.run([str(self.gnu),str(obj),'-o',str(output)],env=self.env,capture_output=True,timeout=90)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(output.exists())
        self.assertIn(b'bar',result.stderr)

    def test_f1647_native_grammar_and_fatal_warnings(self):
        obj=self.obj('.globl foo\nfoo: ret\n.section .drectve,"yn"\n.ascii " -export:foo @3 NONAME -stack 1048576"\n')
        self.image(self.gnu,['--fatal-warnings','-e','mainCRTStartup',obj])
        obj=self.obj('.section .drectve,"yn"\n.ascii " /merge:.data=.text"\n')
        output=self.root/'fatal.exe'
        result=subprocess.run([str(self.gnu),'--fatal-warnings',str(obj),'-o',str(output)],env=self.env,capture_output=True,timeout=90)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(output.exists())

    def test_f1646_legacy_cache_upgrade(self):
        baseline=os.environ.get('THIRD_DOZEN_BASELINE')
        if not baseline: self.skipTest('historical baseline not supplied')
        old=self.root/'old';old.mkdir();linker=old/'x86_64-w64-mingw32-ld';linker.symlink_to(baseline)
        obj=self.obj('.data\n.quad 1\n')
        self.env['BALD_CACHE']=str(self.root/'cache')
        output=self.root/'out.exe'
        self.run_tool([linker,'--incremental',obj,'-o',output])
        old_data=output.read_bytes();pe=struct.unpack_from('<I',old_data,60)[0]
        self.assertEqual(struct.unpack_from('<I',old_data,pe+88)[0],0)
        data,pe=self.image(self.gnu,['--incremental',obj])
        self.assertNotEqual(struct.unpack_from('<I',data,pe+88)[0],0)
        again,_=self.image(self.gnu,['--incremental',obj])
        self.assertEqual(data,again)

    def test_f1646_checksum(self):
        for flags in [[],['--incremental']]:
            if os.environ.get('THIRD_DOZEN_GNU_REFERENCE') and flags:
                continue
            self.env['BALD_CACHE']=str(self.root/'checksum-cache') if flags else '0'
            for value in [1,2]:
                obj=self.obj('.data\n.quad '+str(value)+'\n')
                data, pe = self.image(self.gnu, [*flags,obj])
                at = pe+24+64
                stored = struct.unpack_from('<I', data, at)[0]
                clean = data[:at] + bytes(4) + data[at+4:]
                clean += bytes(len(clean)%2)
                total = sum(struct.unpack('<'+'H'*(len(clean)//2), clean))
                while total >> 16:
                    total = (total & 0xffff) + (total >> 16)
                self.assertEqual(stored, total+len(data))

def elf_sections(data):
    shoff=struct.unpack_from('<Q',data,40)[0]
    count,strings=struct.unpack_from('<HH',data,60)
    headers=[struct.unpack_from('<IIQQQQIIQQ',data,shoff+64*i) for i in range(count)]
    sh=headers[strings]
    names=data[sh[4]:sh[4]+sh[5]]
    result={}
    for i,h in enumerate(headers):
        end=names.find(b'\0',h[0])
        result[names[h[0]:end].decode()] = (i,h,data[h[4]:h[4]+h[5]])
    return result

class RiscvRepairs(PeFixture):
    # Reuse the tool/temporary-directory utilities, not PE test methods.
    def riscv_obj(self,name,source):
        asm=self.root/(name+'.s'); obj=asm.with_suffix('.o')
        asm.write_text(source)
        self.run_tool(['llvm-mc','-triple=riscv64','-filetype=obj',asm,'-o',obj])
        return obj

    def test_f1636_foreign_vendors(self):
        objects=[]
        for n in [1,2]:
            obj=self.riscv_obj(str(n), '.attribute arch,"rv64i2p1"\n.text\n.byte 0\n')
            data=bytearray(obj.read_bytes())
            i,h,attrs=elf_sections(data)['.riscv.attributes']
            block=lambda value: struct.pack('<I',10)+b'foo\0'+bytes([4,value])
            attrs+=block(n)
            shoff=struct.unpack_from('<Q',data,40)[0]
            struct.pack_into('<QQ',data,shoff+64*i+24,len(data),len(attrs))
            data+=attrs;obj.write_bytes(data);objects.append(obj)
        candidate=self.root/'ld.lld';candidate.symlink_to(BINARY)
        gnu=self.root/'ld';gnu.symlink_to(BINARY)
        for partial in [False,True]:
            for linker in [candidate,gnu,reference_lld('ld.lld')]:
                output=self.root/'riscv.elf'
                self.run_tool([linker,*(['-r'] if partial else ['-e','0']),*objects,'-o',output])
                attrs=elf_sections(output.read_bytes())['.riscv.attributes'][2]
                self.assertIn(b'riscv\0',attrs)
                self.assertIn(b'rv64i2p1',attrs)
                self.assertNotIn(b'foo\0',attrs)

    def test_f1637_small_bss_order(self):
        obj=self.riscv_obj('small', '.text\n.globl _start\n_start: ret\n.bss\n.space 65536\n.section .sdata,"aw"\n.word 1\n.section .sbss,"aw",@nobits\n.space 4\n.data\n.word 2\n')
        candidate=self.root/'ld.lld';candidate.symlink_to(BINARY)
        for linker in [candidate,reference_lld('ld.lld')]:
            output=self.root/'riscv.elf'
            self.run_tool([linker,obj,'-o',output])
            sections=elf_sections(output.read_bytes())
            addresses=[sections[name][1][3] for name in ['.data','.sdata','.sbss','.bss']]
            self.assertEqual(addresses,sorted(addresses))
            self.assertEqual(addresses[2]-addresses[1],4)

if __name__ == '__main__':
    unittest.main()
