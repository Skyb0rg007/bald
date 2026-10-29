#!/usr/bin/env python3
"""Independent GNU/LLD ELF, GC, GOT and LTO controls for the oldest20 scope."""
from pathlib import Path
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class OldestElf(Audit):
    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)
        self.refs = self.root / 'refs'
        self.refs.mkdir()
        (self.refs / 'ld').symlink_to(shutil.which('ld'))
        (self.refs / 'ld.lld').symlink_to(reference_lld('ld.lld'))

    def arms(self):
        return [True] if REFERENCE_ONLY else [True, False]

    def cc(self, name, text, flags=()):
        source = self.root / (name + '.c')
        source.parent.mkdir(exist_ok=True, parents=True)
        source.write_text(text)
        output = source.with_suffix('.o')
        self.checked(['clang', '-c', '-O1', *flags, source, '-o', output])
        return output

    def exe(self, objects, flags=(), reference=False, flavor='bald', warm=False):
        directory = self.refs if reference else self.root
        command = ['gcc', '-B' + str(directory) + '/', *(['-fuse-ld=lld'] if flavor == 'ld.lld' else []),
                   *flags, *objects, '-o', self.root / 'out']
        if not reference:
            command += ['-Wl,--no-fork,--threads=1']
        if warm:
            command += ['-Wl,--incremental,--stats']
        result = self.tool(command, cache=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        if warm and os.environ.get('BALD_COMPLETION_ROUTES'):
            with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                stream.write(json.dumps({'test': self.id(), 'status': result.returncode,
                                         'command': list(map(str, command)),
                                         'stderr': result.stderr.decode(errors='replace')}) + '\n')
        if not reference and not warm:
            self.exe(objects, flags, reference, flavor, True)
            fresh_directory = tempfile.TemporaryDirectory(prefix='exe-', dir=self.root / 'fresh')
            self.addCleanup(fresh_directory.cleanup)
            fresh_path = Path(fresh_directory.name) / 'out'
            fresh_command = [*command]
            fresh_command[fresh_command.index('-o') + 1] = fresh_path
            fresh_command += ['-Wl,--incremental,--stats']
            fresh = self.tool(fresh_command)
            self.assertEqual(fresh.returncode, 0, fresh.stderr.decode(errors='replace'))
            if os.environ.get('BALD_COMPLETION_ROUTES'):
                with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                    stream.write(json.dumps({'test': self.id(), 'mode': 'fresh', 'status': fresh.returncode,
                                             'command': list(map(str, fresh_command)),
                                             'stderr': fresh.stderr.decode(errors='replace')}) + '\n')
            self.assertEqual((self.root / 'out').read_bytes(), fresh_path.read_bytes())
            self.exe(objects, flags, reference, flavor, True)
            self.assertEqual((self.root / 'out').read_bytes(), fresh_path.read_bytes())
        return self.root / 'out'

    def link_ok(self, flavor, objects, flags=(), reference=False, retained=True):
        result, path = self.link(flavor, objects, flags, reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        if not reference and retained:
            self.compare(flavor, objects, flags)
            self.compare(flavor, objects, flags)
        return path

    def test_f1284_competing_common_provider_size_alignment(self):
        common = self.obj('common', '.bss\n.byte 0\n.comm foo,8,4\n.comm neighbor,8,8\n')
        main = self.obj('entry', '.globl _start\n_start: lea foo(%rip),%rax; mov $60,%eax; xor %edi,%edi; syscall\n')
        libraries = []
        for name, section, size, align in [('A', '.bss', 128, 16), ('B', '.data', 32, 64)]:
            obj = self.obj(name, f'{section}\n.balign 256\n.zero {align}\n.globl foo\n.type foo,@object\nfoo: .zero {size}\n.size foo,{size}\n')
            lib = self.root / (name + '.so')
            self.checked(['ld', '-shared', '-soname', lib.name, obj, '-o', lib])
            libraries.append(lib)
        for flavor in ['bald', 'ld.lld']:
            for order in [libraries, list(reversed(libraries))]:
                expected = None
                for reference in self.arms():
                    path = self.link_ok(flavor, [main, common, *order], reference=reference)
                    image = Elf(path)
                    foo = image.symbols()['foo']
                    facts = (foo[1], foo[0] % (64 if flavor == 'bald' else 4))
                    if reference:
                        expected = facts
                    self.assertEqual(facts, expected)
                    if flavor == 'bald':
                        self.assertEqual(facts, (32, 0))

    def test_f1287_moving_absolute_alias_got_runtime(self):
        data = self.cc('data', 'int arr[4]={0,1,2,3};')
        main = self.cc('got-main', 'extern int al[]; int main(void){return al[0]==2?42:3;}', ['-fPIC'])
        for flavor in ['bald', 'ld.lld']:
            for relax in [[], ['-Wl,--no-relax'], ['-Wl,-z,pack-relative-relocs']]:
                for form in (['defsym', 'script', 'absolute'] if flavor == 'bald' else ['defsym', 'script']):
                    script = self.root / 'aliases.ld'
                    script.write_text('al = ' + ('ABSOLUTE(arr + 8)' if form == 'absolute' else 'arr + 8') + ';')
                    flags = ['-pie', *relax, *(['-Wl,--defsym=al=arr+8'] if form == 'defsym' else [str(script)])]
                    for reference in self.arms():
                        path = self.exe([main, data], flags, reference, flavor)
                        self.assertEqual(self.tool([path]).returncode, 42, (flavor, form, reference))
                        if flavor == 'bald':
                            self.assertEqual(Elf(path).symbols()['al'][4], 0xfff1)

    def test_f1287_assignment_probes_preserve_operators_and_history(self):
        data = self.cc('probe-data', 'int arr[4]={2,3,5,7};')
        main = self.cc('probe-main', 'extern int a0,a1,a2,a3,a4,a5,a6,before,after; '
                       'int main(void){return a0==2&&a1==5&&a2==5&&a3==2&&a4==7&&a5==5&&a6==5'
                       '&&before==3&&after==5?42:3;}', ['-fPIC'])
        script = self.root / 'probes.ld'
        script.write_text('a0 = arr + 0; a1 = arr + 8; a2 = 8 + arr; a3 = arr - 0; a4 = arr + 12; a5 = arr + 8; a6 = arr + 8; '
                          'history = arr + 4; before = history; history = arr + 8; after = history;')
        for flavor in ['bald', 'ld.lld']:
            for flags in [[], ['-Wl,--no-relax']]:
                for reference in self.arms():
                    path = self.exe([main, data, script], ['-pie', *flags], reference, flavor)
                    self.assertEqual(self.tool([path]).returncode, 42, (flavor, flags, reference))

        # GNU SEGMENT_START is an address probe even with a fixed default;
        # LLD evaluates that default. A preceding plain alias must not lend
        # GNU's wrapper its fixedness through the repeated-expression memo.
        fixed = self.obj('segment-fixed', '.globl fixed\n.set fixed,42\n')
        for expression, value in [('fixed', 42), ('fixed + 8', 50), ('8 + fixed', 50)]:
            for flavor in ['bald', 'ld.lld']:
                source = ('extern int alias; extern char __ehdr_start[]; int main(void){return '
                          '(unsigned long)&alias' + ('-(unsigned long)__ehdr_start' if flavor == 'bald' else '')
                          + '==' + str(value) + '?42:3;}')
                main = self.cc('segment-main', source, ['-fPIC'])
                for reversed_order in [False, True]:
                    assignments = ['unused = ' + expression + ';',
                                   'alias = SEGMENT_START("missing", ' + expression + ');']
                    script.write_text(' '.join(reversed(assignments) if reversed_order else assignments))
                    for reference in self.arms():
                        path = self.exe([main, fixed, script], ['-pie', '-Wl,--no-relax'], reference, flavor)
                        self.assertEqual(self.tool([path]).returncode, 42,
                                         (expression, flavor, reversed_order, reference))

    def test_f1287_mixed_fixed_and_moving_got_assignments(self):
        data = self.cc('mixed-data', 'int arr[4]={0,1,2,3};')
        declarations = 'extern unsigned long fixedvalues[];\n' + ''.join(f'extern int moved{i}[], nativefixed{i};\n' for i in range(8))
        conditions = '&&'.join(f'moved{i}[0]==2&&(unsigned long)&nativefixed{i}=={42+i}&&fixedvalues[{i}]=={42+i}' for i in range(8))
        main = self.cc('mixed-main', declarations + 'int main(void){return ' + conditions + '?42:3;}', ['-fPIC'])
        fixed = self.obj('fixed-data', ''.join(f'.globl nativefixed{i}\n.set nativefixed{i},{42+i}\n' for i in range(8))
                         + '.data\n.globl fixedvalues\nfixedvalues:\n' + ''.join(f'.quad fixed{i}\n' for i in range(8)))
        script = self.root / 'mixed.ld'
        script.write_text(''.join(f'fixed{i} = {42+i}; moved{i} = arr + 8;\n' for i in range(8)))
        for flavor in ['bald', 'ld.lld']:
            for flags in [[], ['-Wl,--no-relax'], ['-Wl,-z,pack-relative-relocs']]:
                for reference in self.arms():
                    path = self.exe([main, data, fixed, script], ['-pie', *flags], reference, flavor)
                    self.assertEqual(self.tool([path]).returncode, 42, (flavor, flags, reference))
                    symbols = Elf(path).symbols()
                    for index in range(8):
                        self.assertEqual((symbols['fixed' + str(index)][0], symbols['fixed' + str(index)][4]), (42+index, 0xfff1))

    def test_f1292_ir_comdat_keeps_original_owner(self):
        ll = self.root / 'ir.ll'
        ll.write_text('target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"\n'
                      'target triple = "x86_64-unknown-linux-gnu"\n$foo = comdat any\n'
                      '@foo = linkonce_odr global i32 31, comdat($foo), align 4\n@irmarker = global i32 91\n')
        ir = ll.with_suffix('.o')
        self.checked(['llvm-as', ll, '-o', ir])
        entry = self.obj('entry', '.globl _start\n_start: mov foo(%rip),%edi; mov $60,%eax; syscall\n')
        for kind in ['weak', 'gnu_unique_object']:
            native = self.obj('native', '.section .data.foo,"awG",@progbits,foo,comdat\n.globl foo\n'
                              + ('.weak foo\n.type foo,@object\n' if kind == 'weak' else '.type foo,@gnu_unique_object\n')
                              + 'foo: .long 32\n.size foo,4\n')
            for first in [True, False]:
                for gc in [[], ['--gc-sections']]:
                    for reference in self.arms():
                        path = self.link_ok('ld.lld', [entry, *([ir, native] if first else [native, ir])], ['-u', 'irmarker', *gc], reference)
                        self.assertEqual(self.tool([path]).returncode, 31 if first else 32, (kind, first, reference))
                        foo = Elf(path).symbols()['foo']
                        self.assertNotEqual(foo[4], 0)
                        self.assertEqual(foo[1], 4)

    def test_f1292_strong_discarded_definition_still_diagnoses(self):
        ll = self.root / 'ir.ll'
        ll.write_text('target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"\n'
                      'target triple = "x86_64-unknown-linux-gnu"\n$foo = comdat any\n'
                      '@foo = linkonce_odr global i32 31, comdat($foo), align 4\n@irmarker = global i32 91\n')
        ir = ll.with_suffix('.o')
        self.checked(['llvm-as', ll, '-o', ir])
        entry = self.obj('entry', '.globl _start\n_start:mov foo(%rip),%edi;mov $60,%eax;syscall\n')
        native = self.obj('native', '.section .data.foo,"awG",@progbits,foo,comdat\n.globl foo\n.type foo,@object\nfoo:.long 32\n.size foo,4\n')
        for gc in [[], ['--gc-sections']]:
            for reference in self.arms():
                result, _ = self.link('ld.lld', [entry, ir, native], ['-u', 'irmarker', *gc], reference=reference)
                self.assertNotEqual(result.returncode, 0, (gc, reference, result.stderr))
                self.assertIn(b'discarded' if reference else b'foo', result.stderr)

    def test_f1292_unreferenced_discarded_strong_is_harmless(self):
        ll = self.root / 'ir.ll'
        ll.write_text('target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"\n'
                      'target triple = "x86_64-unknown-linux-gnu"\n$foo = comdat any\n'
                      '@foo = linkonce_odr global i32 31, comdat($foo), align 4\n@irmarker = global i32 91\n')
        ir = ll.with_suffix('.o')
        self.checked(['llvm-as', ll, '-o', ir])
        native = self.obj('native', '.section .data.foo,"awG",@progbits,foo,comdat\n.globl foo\n.type foo,@object\nfoo:.long 32\n.size foo,4\n')
        for dead_reference in [False, True]:
            entry = self.obj('entry', '.globl _start\n_start:mov $42,%edi;mov $60,%eax;syscall\n'
                             + ('.section .text.dead,"ax",@progbits\nunused:mov foo(%rip),%eax;ret\n' if dead_reference else ''))
            for reference in self.arms():
                path = self.link_ok('ld.lld', [entry, ir, native], ['-u', 'irmarker', '--gc-sections'], reference)
                self.assertEqual(self.tool([path]).returncode, 42)

    def test_f1294_nested_thin_archive_backend_module_identity(self):
        for layout in ['relative', 'absolute']:
            main = self.cc('main', 'int b(int);int main(void){return b(41);}', ['-flto=thin'])
            helper = self.cc('dir/t', 'int b(int x){return x+1;}', ['-flto=thin'])
            archive = self.root / 'dir/t.a'
            self.checked(['llvm-ar', 'rcsT', archive, helper])
            for mode in ['--thinlto-index-only=idx', '--thinlto-emit-index-files', '-save-temps']:
                for reference in self.arms():
                    for old in self.root.glob('dir/t.a(*'):
                        old.unlink()
                    if (self.root / 'idx').exists():
                        (self.root / 'idx').unlink()
                    flag = str(archive) if layout == 'absolute' else 'dir/t.a'
                    path = self.link_ok('ld.lld', [main, flag], ['-e', 'main', mode], reference, retained=False)
                    if mode.startswith('--thinlto-index-only'):
                        self.assertTrue((self.root / 'idx').is_file())
                        self.assertEqual(len(list(self.root.glob('dir/t.a(t.o at *).thinlto.bc'))), 1)
                    elif mode == '-save-temps':
                        modules = list(self.root.glob('dir/t.a(t.o at *).0.preopt.bc'))
                        self.assertEqual(len(modules), 1, list(self.root.rglob('*.bc')))
                        self.assertEqual(modules[0].read_bytes()[:2], b'BC')
                        self.assertFalse(any(self.root.glob('dir/t.a(dir*')))
                    else:
                        self.assertEqual(len(list(self.root.glob('dir/t.a(t.o at *).thinlto.bc'))), 1)
                    if not mode.startswith('--thinlto-index-only'):
                        self.assertNotEqual(Elf(path).symbols()['b'][4], 0)

    def test_f1297_nonalloc_metadata_gc_and_note_roots(self):
        for holder in ['.mymeta', '.debug_info', '.note.stapsdt']:
            kind = '@note' if holder == '.note.stapsdt' else '@progbits'
            obj = self.obj('metadata', '.text\n.globl _start\n_start: mov $60,%eax; mov $42,%edi; syscall\n'
                           '.section .text.dead,"ax",@progbits\ndead: ret\n'
                           f'.section {holder},"",{kind}\n.quad dead\n')
            for partial in [False, True]:
                for reference in self.arms():
                    flags = ['--gc-sections', '-u', '_start', *(['-r'] if partial else [])]
                    path = self.link_ok('bald', [obj], flags, reference)
                    image = Elf(path)
                    self.assertEqual(holder in image.sections, holder != '.mymeta')
                    self.assertEqual('dead' in image.symbols(), holder == '.note.stapsdt')
                    if not partial:
                        self.assertEqual(self.tool([path]).returncode, 42)

        # The original real-world failure involved a glibc static archive
        # member whose collected function is named by a SystemTap probe note.
        pthread = self.cc('pthread-static', '#include <pthread.h>\n'
                          'void unused(pthread_cond_t*c){pthread_cond_destroy(c);}\nint main(void){return 42;}\n', ['-ffunction-sections'])
        for reference in self.arms():
            path = self.exe([pthread], ['-static', '-Wl,--gc-sections'], reference)
            self.assertEqual(self.tool([path]).returncode, 42)

    def test_f1297_explicit_keep_metadata_roots_code(self):
        obj = self.obj('kept-metadata', '.globl _start\n_start:mov $42,%edi;mov $60,%eax;syscall\n'
                       '.section .text.dead,"ax",@progbits\ndead:call kept_helper;ret\n'
                       '.section .text.kept_helper,"ax",@progbits\nkept_helper:ret\n'
                       '.section .text.debugdead,"ax",@progbits\ndebugdead:ret\n'
                       '.section .mymeta,"",@progbits\n.quad dead\n'
                       '.section .debug_info,"",@progbits\n.quad debugdead\n')
        script = self.root / 'keep-metadata.ld'
        script.write_text('SECTIONS { .mymeta : { KEEP(*(.mymeta)) } } INSERT AFTER .text;')
        for reference in self.arms():
            path = self.link_ok('bald', [obj], ['--gc-sections', '-T', script], reference)
            image = Elf(path)
            self.assertIn('.mymeta', image.sections)
            self.assertIn('dead', image.symbols())
            self.assertIn('kept_helper', image.symbols())
            self.assertNotIn('debugdead', image.symbols())
            self.assertEqual(struct.unpack('<Q', image.section_bytes(image.sections['.mymeta']))[0], image.symbols()['dead'][0])
            self.assertEqual(image.section_bytes(image.sections['.debug_info']), bytes(8))
            self.assertEqual(self.tool([path]).returncode, 42)

    def test_f1297_malformed_metadata_is_an_error(self):
        obj = self.obj('bad-metadata', '.globl _start\n_start:ret\n.section .text.dead,"ax",@progbits\ndead:ret\n.section .mymeta,"",@progbits\n.quad dead\n')
        image = Elf(obj)
        data = bytearray(obj.read_bytes())
        offset = image.sections['.rela.mymeta'][4]
        struct.pack_into('<Q', data, offset + 8, (0xffffffff << 32) | 1)
        obj.write_bytes(data)
        for reference in self.arms():
            result, _ = self.link('bald', [obj], ['--gc-sections'], reference=reference)
            # GNU discards this entire ordinary holder before reading its bad
            # symbol; Bald may diagnose malformed input, but must stay fallible.
            self.assertIn(result.returncode, [0, 1])
            self.assertNotIn(b'panicked', result.stderr)

    def test_f1298_shared_symbols_extract_in_dynsym_order(self):
        one = self.cc('one', 'int s5(void){return 1;}')
        two = self.cc('two', 'int s5(void); int s6=6; void *r=(void*)&s5;')
        archive = self.root / 'lib.a'
        self.checked(['ar', 'rcs', archive, one, two])
        shared = self.cc('shared', 'extern int s6; int *so_r=&s6; int s5(void){return 2;}', ['-fPIC'])
        library = self.root / 'libso.so'
        self.checked(['ld', '-shared', '-soname', library.name, shared, '-o', library])
        # The undefined s6 must precede the s5 definition in the actual dynsym.
        dynamic = Elf(library).symbols(dynamic=True)
        raw = self.checked(['readelf', '--dyn-syms', library]).decode()
        s6 = next(int(line.split(':')[0]) for line in raw.splitlines() if line.split() and line.split()[-1] == 's6')
        s5 = next(int(line.split(':')[0]) for line in raw.splitlines() if line.split() and line.split()[-1] == 's5')
        self.assertLess(s6, s5)
        self.assertEqual(dynamic['s6'][4], 0)
        main = self.cc('main', 'int s5(void); int main(void){return s5()==1?42:3;}')
        for needed in ['--no-as-needed', '--as-needed']:
            for reference in self.arms():
                path = self.exe([archive, '-Wl,' + needed, library, main], ['-Wl,-rpath,' + str(self.root)], reference, 'ld.lld')
                self.assertEqual(self.tool([path]).returncode, 42, (needed, reference))
                self.assertNotEqual(Elf(path).symbols()['s6'][4], 0)

    def test_f1298_many_shared_reference_coordinates(self):
        count = 8
        members = []
        for index in range(count):
            members.append(self.cc('one' + str(index), f'int x{index}(void){{return 1;}}'))
            members.append(self.cc('two' + str(index), f'int x{index}(void); int y{index}=6; void *r{index}=(void*)&x{index};'))
        archive = self.root / 'many.a'
        self.checked(['ar', 'rcs', archive, *members])
        source = ''.join(f'extern int y{index}; int *so_r{index}=&y{index}; int x{index}(void){{return 2;}}\n' for index in range(count))
        shared = self.cc('many-shared', source, ['-fPIC'])
        library = self.root / 'libmany.so'
        self.checked(['ld', '-shared', '-soname', library.name, shared, '-o', library])
        source = ''.join(f'int x{index}(void);\n' for index in range(count))
        source += 'int main(void){return ' + '+'.join(f'x{index}()' for index in range(count)) + f'=={count}?42:3;}}'
        main = self.cc('many-main', source)
        for needed in ['--no-as-needed', '--as-needed']:
            for reference in self.arms():
                path = self.exe([archive, '-Wl,' + needed, library, main], ['-Wl,-rpath,' + str(self.root)], reference, 'ld.lld')
                self.assertEqual(self.tool([path]).returncode, 42, (needed, reference))
                for index in range(count):
                    self.assertNotEqual(Elf(path).symbols()['y' + str(index)][4], 0)


if __name__ == '__main__':
    unittest.main()
