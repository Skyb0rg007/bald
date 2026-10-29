#!/usr/bin/env python3
"""Round seven F1374--F1383 reference and runtime regressions."""
from pathlib import Path
import struct
import os
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Round7(Audit):
    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, path = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Elf(path)

    def test_f1374_gnu_loongarch_undefined_weak_branches(self):
        obj = self.obj('weak', '.weak w\n.globl _start\n_start:\nbl w\nb w\nbeqz $a0,w\nbeq $a0,$a1,w\nret\n', 'loongarch64-linux-gnu')
        for base in [0x120000000, 0x10000]:
            image = self.linked('bald', [obj], ['-static', '-Ttext=' + hex(base)])
            data = image.section_bytes(image.sections['.text'])
            if os.environ.get('BALD_GNU_LOONGARCH_LD'):
                oracle = self.root / 'gnu-la'
                self.checked([os.environ['BALD_GNU_LOONGARCH_LD'], '-static', '-Ttext=' + hex(base), obj, '-o', oracle])
                reference = Elf(oracle)
                self.assertEqual(data, reference.section_bytes(reference.sections['.text']))
            # Every undefined weak branch has zero displacement in GNU mode.
            for word, mask in zip(struct.unpack('<4I', data[:16]), [0x3ffffff, 0x3ffffff, 0x3fffc1f, 0x3fffc00]):
                self.assertEqual(word & mask, 0)
        result, _ = self.link('ld.lld', [obj], ['-Ttext=0x120000000'])
        self.assertNotEqual(result.returncode, 0)
        # A definition at zero remains range-checked; a real weak body is called.
        for flavor in ['bald', 'ld.lld']:
            result, _ = self.link(flavor, [obj], ['-Ttext=0x120000000', '--defsym=w=0'])
            self.assertNotEqual(result.returncode, 0)
        provider = self.obj('weak-provider', '.weak w\nw: ret\n', 'loongarch64-linux-gnu')
        image = self.linked('bald', [obj, provider], ['-Ttext=0x120000000'])
        self.assertNotEqual(struct.unpack('<I', image.bytes_at(image.symbols()['_start'][0], 4))[0] & 0x3ffffff, 0)


    def test_f1375_lld_loongarch_default_base(self):
        obj = self.obj('base', '.weak w\n.globl _start\n_start: bl w\nret\n', 'loongarch64-linux-gnu')
        for flags in [[], ['-static']]:
            for reference in [True, False]:
                image = self.linked('ld.lld', [obj], flags, reference)
                self.assertEqual(min(p[3] for p in image.segments if p[0] == 1), 0x10000)
        image = self.linked('bald', [self.obj('plain', '.globl _start\n_start: ret\n', 'loongarch64-linux-gnu')])
        self.assertEqual(min(p[3] for p in image.segments if p[0] == 1), 0x120000000)

    def test_f1376_relaxation_retains_gnu_text_groups(self):
        cases = [('riscv64-linux-gnu', '.option rvc\n', 'tail bar', 3000, 'li a0,42\nli a7,93\necall'),
                 ('loongarch64-linux-gnu', '', 'la.local $a0,bar', 3000000, 'ret')]
        for target, prefix, call, gap, tail in cases:
            obj = self.obj('order', prefix + '.text\n.globl _start\n_start:\n' + call + '\n.space ' + str(gap) + '\n.section .text.unlikely,"ax",@progbits\n.globl bar\nbar:\n' + tail + '\n', target)
            for flags in [[], ['--no-relax']]:
                image = self.linked('bald', [obj], flags)
                names = image.symbols()
                self.assertLess(names['bar'][0], names['_start'][0])
                if target.startswith('riscv') and os.environ.get('BALD_QEMU_RISCV'):
                    result = self.tool([os.environ['BALD_QEMU_RISCV'], self.root / 'out'])
                    self.assertEqual(result.returncode, 42, result.stderr)
            self.linked('ld.lld', [obj])

    def test_f1377_ppc32_got_uses_signed_window(self):
        count = 12000
        obj = self.obj('got', '.globl _start\n_start:\nbl _GLOBAL_OFFSET_TABLE_-4\nmflr 30\n' + ''.join(f'lwz 3,v{i}@got(30)\n' for i in range(count)) + 'lwz 3,0(3)\nli 0,1\nsc\n.data\n.long _GLOBAL_OFFSET_TABLE_\n' + ''.join(f'.globl v{i}\nv{i}: .long {i}\n' for i in range(count)), 'powerpc-linux-gnu')
        for flags in [[], ['-pie'], ['-shared']]:
            image = self.linked('bald', [obj], flags)
            got = image.sections['.got']; base = image.symbols()['_GLOBAL_OFFSET_TABLE_'][0]
            self.assertEqual(base - got[3], 0x8000)
            self.assertTrue(got[2] & 4)
            self.assertEqual(image.bytes_at(base - 4, 4), bytes.fromhex('4e800021'))
            words = struct.unpack('>' + 'I' * count, image.bytes_at(image.symbols()['_start'][0] + 8, count * 4))
            targets = set()
            symbols = image.symbols()
            for index, word in enumerate(words):
                offset = struct.unpack('>h', struct.pack('>H', word & 0xffff))[0]
                self.assertTrue(got[3] <= base + offset < got[3] + got[5])
                targets.add(base + offset)
                if flags != ['-shared']:
                    self.assertEqual(struct.unpack('>I', image.bytes_at(base + offset, 4))[0], symbols[f'v{index}'][0])
            self.assertEqual(len(targets), count)
            self.assertTrue(any(address < base for address in targets))
            self.assertTrue(any(address > base for address in targets))
            if os.environ.get('BALD_GNU_PPC_LD'):
                oracle = self.root / 'gnu-ppc'
                self.checked([os.environ['BALD_GNU_PPC_LD'], *flags, obj, '-o', oracle])
                reference = Elf(oracle)
                refbase = reference.symbols()['_GLOBAL_OFFSET_TABLE_'][0]
                self.assertEqual(refbase - reference.sections['.got'][3], base - got[3])
                self.assertEqual(reference.bytes_at(refbase - 4, 4), image.bytes_at(base - 4, 4))
            if not flags and os.environ.get('BALD_QEMU_PPC'):
                result = self.tool([os.environ['BALD_QEMU_PPC'], self.root / 'out'])
                self.assertEqual(result.returncode, (count - 1) & 255, result.stderr)

    def test_f1378_arm_untyped_script_symbols_preserve_state_and_data(self):
        for branch in ['bl rom_entry', 'b.w rom_entry', 'beq.w rom_entry']:
            obj = self.obj('thumb', '.syntax unified\n.arch armv7-a\n.thumb\n.globl _start\n.thumb_func\n_start:\n' + branch + '\n.section .rom,"ax",%progbits\n.thumb\nadds r0,#42\nbx lr\n', 'thumbv7a-linux-gnueabihf')
            script = self.root / 'arm.ld'; script.write_text('ENTRY(_start) SECTIONS { .text 0x10000 : { *(.text) } .rom 0x20000 : { *(.rom) } rom_entry = ADDR(.rom); }')
            for flags in [['-T', script], ['-Ttext=0x10000', '--defsym=rom_entry=0x20000']]:
                expected = self.linked('ld.lld', [obj], flags, True)
                for flavor in ['bald', 'ld.lld']:
                    actual = self.linked(flavor, [obj], flags)
                    self.assertEqual(actual.section_bytes(actual.sections['.text']), expected.section_bytes(expected.sections['.text']))
        # A typed ARM function alias must still interwork from Thumb.
        obj = self.obj('typed', '.syntax unified\n.arch armv7-a\n.thumb\n.globl _start\n.thumb_func\n_start: bl rom_entry\n.section .rom,"ax",%progbits\n.arm\n.globl target\n.type target,%function\ntarget: bx lr\n', 'thumbv7a-linux-gnueabihf')
        script = self.root / 'typed.ld'; script.write_text('ENTRY(_start) SECTIONS { .text 0x10000 : { *(.text) } .rom 0x20000 : { *(.rom) } rom_entry = target; }')
        for flags in [['-T', script], ['-Ttext=0x10000', '--section-start=.rom=0x20000', '--defsym=rom_entry=target']]:
            expected = self.linked('ld.lld', [obj], flags, True)
            for flavor in ['bald', 'ld.lld']:
                actual = self.linked(flavor, [obj], flags)
                self.assertEqual(actual.section_bytes(actual.sections['.text']), expected.section_bytes(expected.sections['.text']))
        obj = self.obj('mprofile', '.syntax unified\n.arch armv7-m\n.thumb\n.globl _start\n.thumb_func\n_start: bl rom_entry\n', 'thumbv7m-linux-gnueabi')
        flags = ['-Ttext=0x10000', '--defsym=rom_entry=0x11000']
        expected = self.linked('ld.lld', [obj], flags, True)
        for flavor in ['bald', 'ld.lld']:
            actual = self.linked(flavor, [obj], flags)
            self.assertEqual(actual.section_bytes(actual.sections['.text']), expected.section_bytes(expected.sections['.text']))
        if os.environ.get('BALD_QEMU_ARM'):
            obj = self.obj('runtime-thumb', '.syntax unified\n.arch armv7-a\n.thumb\n.globl _start\n.thumb_func\n_start: movs r0,#0\nbl rom_entry\nmovs r7,#1\nsvc #0\n.section .rom,"ax",%progbits\n.thumb\nadds r0,#42\nbx lr\n', 'thumbv7a-linux-gnueabihf')
            script = self.root / 'runtime.ld'; script.write_text('ENTRY(_start) SECTIONS { .text 0x10000 : { *(.text) } .rom 0x20000 : { *(.rom) } rom_entry = ADDR(.rom); }')
            for flavor in ['bald', 'ld.lld']:
                self.linked(flavor, [obj], ['-T', script])
                result = self.tool([os.environ['BALD_QEMU_ARM'], self.root / 'out'])
                self.assertEqual(result.returncode, 42, result.stderr)
        obj = self.obj('literal', '.syntax unified\n.arch armv7-a\n.thumb\n.globl _start\n.thumb_func\n_start:\nldrb.w r0,flagbyte\nbx lr\n.byte 1,2,3,4\n', 'thumbv7a-linux-gnueabihf')
        flags = ['-Ttext=0x10000', '--defsym=flagbyte=0x10009']
        expected = self.linked('ld.lld', [obj], flags, True)
        actual = self.linked('ld.lld', [obj], flags)
        self.assertEqual(actual.section_bytes(actual.sections['.text']), expected.section_bytes(expected.sections['.text']))

    def compile(self, name, source, flags=()):
        path = self.root / (name + '.c'); path.write_text(source)
        obj = path.with_suffix('.o'); self.checked(['clang', '-O1', '-fno-builtin', *flags, '-c', path, '-o', obj]); return obj

    def library(self, kind='function', versioned=False):
        source = {'function':'int status(void){return 7;}', 'ifunc':'static int impl(void){return 7;} static void *resolver(void){return impl;} int status(void) __attribute__((ifunc("resolver")));', 'object':'int status=7;'}[kind]
        source += 'int lib_call(void){return ' + ('status;' if kind == 'object' else 'status();') + '}'
        obj = self.compile('library', source, ['-fPIC', '-O0'])
        flags = []
        if versioned:
            path = self.root / 'v.map'; path.write_text('V1 { global: *; };'); flags = ['-Wl,--version-script=' + str(path)]
        lib = self.root / 'libcase.so'; self.checked(['clang', '-shared', obj, *flags, '-o', lib]); return lib

    def executable(self, objects, reference=False, output='program'):
        path = self.root / output
        linker = '/usr/bin/ld' if reference else str(self.root / 'bald')
        self.checked(['clang', '--ld-path=' + linker, *objects, '-Wl,-rpath,' + str(self.root), '-o', path])
        return path

    def test_f1379_earlier_versioned_dso_conflicting_type_not_exported(self):
        main = self.compile('main', '#include <stdio.h>\nextern int status; int lib_call(void); int main(){printf("%d %d\\n",status,lib_call());}')
        for flags, definition in [([], 'int status=5;'), ([], '__attribute__((weak)) int status=5;'), (['-fcommon'], 'int status;')]:
            own = self.compile('own', definition, flags); lib = self.library(versioned=True)
            for reference in [True, False]:
                path = self.executable([main, lib, own], reference)
                self.assertNotIn('status', {k:v for k,v in Elf(path).symbols(True).items() if v[4]})
                self.assertEqual(self.checked([path]), (b'0 7\n' if flags else b'5 7\n'))
        main = self.compile('main', '#include <stdio.h>\nint status(void); int lib_call(void); int main(){printf("%d %d\\n",status(),lib_call());}')
        for attribute in ['', '__attribute__((weak)) ']:
            own = self.compile('own', attribute + 'int status(void){return 5;}')
            lib = self.library('object', versioned=True)
            for reference in [True, False]:
                path = self.executable([main, lib, own], reference)
                self.assertNotIn('status', {k:v for k,v in Elf(path).symbols(True).items() if v[4]})
                self.assertEqual(self.checked([path]), b'5 7\n')

    def test_f1380_late_common_dso_only_function_reference(self):
        main = self.compile('main', '#include <stdio.h>\nint lib_call(void); int main(){printf("%d\\n",lib_call());}')
        own = self.compile('own', 'int status;', ['-fcommon'])
        for versioned in [False, True]:
            lib = self.library(versioned=versioned)
            for objects in [[main, lib, own], [main, own, lib]]:
                for reference in [True, False]:
                    path = self.executable(objects, reference)
                    self.assertEqual(self.checked([path]), b'7\n')
                    self.assertNotIn('status', {k:v for k,v in Elf(path).symbols(True).items() if v[4]})
        # A regular reference retains GNU's export for an unversioned provider.
        main = self.compile('ref', 'extern int status; int lib_call(void); void *volatile keep=(void*)lib_call; int main(){return status;}')
        lib = self.library()
        for reference in [True, False]:
            path = self.executable([main, lib, own], reference)
            self.assertNotEqual(Elf(path).symbols(True)['status'][4], 0)

    def test_f1381_strong_untyped_dso_displaces_common(self):
        obj = self.obj('data', '.data\n.globl x\nx: .quad 7\n.section .note.GNU-stack,"",@progbits\n')
        lib = self.root / 'libdata.so'; self.checked(['ld', '-shared', obj, '-o', lib])
        for mode in ['-fPIC', '-fPIE']:
            main = self.compile('main', '#include <stdio.h>\nlong x; int main(){printf("%ld\\n",x);}', ['-fcommon', mode])
            for objects in [[main, lib], [lib, main]]:
                for reference in [True, False]:
                    path = self.executable(objects, reference)
                    self.assertEqual(self.checked([path]), b'7\n' if mode == '-fPIC' else b'0\n', (mode, reference))
                    if mode == '-fPIC':
                        self.assertEqual(Elf(path).symbols(True)['x'][4], 0)
                    else:
                        relocations = self.checked(['llvm-readelf', '-r', path])
                        self.assertIn(b'R_X86_64_COPY', relocations)

    def test_f1382_func_ifunc_interposition(self):
        main = self.compile('main', '#include <stdio.h>\nint status(void); int lib_call(void); int main(){printf("%d %d\\n",status(),lib_call());}')
        for kind, own_source in [('ifunc', 'int status(void){return 5;}'), ('function', 'static int impl(void){return 5;} static void *resolver(void){return impl;} int status(void) __attribute__((ifunc("resolver")));')]:
            own = self.compile('own', own_source); lib = self.library(kind)
            for reference in [True, False]:
                path = self.executable([main, own, lib], reference)
                self.assertEqual(self.checked([path]), b'5 5\n', (kind, reference))
                self.assertNotEqual(Elf(path).symbols(True)['status'][4], 0)
        lib = self.library('ifunc')
        for source in ['__attribute__((weak)) int status(void){return 5;}', None]:
            own = self.compile('own', source) if source else self.obj('notype', '.globl status\nstatus: mov $5,%eax; ret\n.section .note.GNU-stack,"",@progbits\n')
            for reference in [True, False]:
                path = self.executable([main, own, lib], reference)
                self.assertEqual(self.checked([path]), b'5 5\n')

    def test_f1383_implicit_search_dirs_expand_sysroot(self):
        root = self.root / 'sysroot'; (root / 'opt/lib').mkdir(parents=True)
        obj = self.obj('baz', '.globl baz\nbaz: ret\n')
        self.checked(['ld', '-shared', obj, '-soname', 'libbaz.so', '-o', root / 'opt/lib/libbaz.so'])
        main = self.obj('main', '.globl _start\n_start: call baz\n')
        for flavor, markers in [('bald', ['=', '$SYSROOT']), ('ld.lld', ['='])]:
            for marker in markers:
                script = self.root / 'implicit.ld'; script.write_text(f'SEARCH_DIR("{marker}/opt/lib") INPUT(-lbaz)')
                for reference in [True, False]:
                    self.linked(flavor, [main, script], ['--sysroot=' + str(root)], reference)


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
