#!/usr/bin/env python3
"""F425–F436: GNU/LLVM ELF argument contracts, full links and retained controls.

BALD_TEST_FORMAT=elf selects this suite; other format filters select no tests.
BALD_AUDIT_REFERENCE_ONLY=1 qualifies fixtures against GNU ld and pinned LLVM.
"""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

REFERENCE_ONLY = os.environ.get('BALD_AUDIT_REFERENCE_ONLY') == '1'
TEST_FORMAT = os.environ.get('BALD_TEST_FORMAT')


class Arguments(Audit):
    def setUp(self):
        super().setUp()
        self.environment = {}

    def tool(self, args, cache=False):
        env = dict(os.environ, BALD_CACHE=str(self.root/'cache') if cache else 'off')
        env.pop('LDEMULATION', None)
        env.update(self.environment)
        return subprocess.run(list(map(str, args)), cwd=self.root, env=env,
                              capture_output=True, timeout=90)

    def link(self, flavor, objects, flags=(), **kwargs):
        if REFERENCE_ONLY:
            kwargs['reference'] = True
            flags = [flag for flag in flags if flag != '--incremental']
        return super().link(flavor, [*objects, *flags], (), **kwargs)

    def expect_reference(self, flavor, objects, flags=(), success=True):
        result, output = self.link(flavor, objects, flags, output='reference', reference=True)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode(errors='replace'))
        return output

    def start(self, call=False):
        source = '.text\n.globl _start\n_start:\n'
        source += 'call foo\nmov %eax,%edi\n' if call else 'mov value(%rip),%edi\n'
        source += 'mov $60,%eax\nsyscall\n'
        if not call:
            source += '.data\n.globl value\n.hidden value\nvalue: .long 42\n.bss\n.lcomm scratch,16\n'
        return self.obj('start', source)

    def archive(self, relative, value=42, symbol='foo'):
        path = self.root/relative
        path.parent.mkdir(parents=True, exist_ok=True)
        obj = self.obj('member', f'.text\n.globl {symbol}\n{symbol}: mov ${value},%eax\nret\n')
        self.checked(['llvm-ar', 'rcs', path, obj])
        return path

    def executes(self, image, expected):
        if os.uname().machine != 'x86_64':
            return
        result = self.tool([image])
        self.assertEqual(result.returncode, expected, result.stderr)

    def info(self, mode, *flags, reference=False):
        if REFERENCE_ONLY or reference:
            binary = 'ld' if mode == 'bald' else reference_lld('ld.lld')
        else:
            binary = self.root/mode
        return self.tool([binary, *flags])

    def test_elf_F425_default_library_dirs_follow_user_paths(self):
        main = self.start(call=True)
        self.archive('sdk/usr/lib/libfoo.a')
        flags = ['-static', '--sysroot='+str(self.root/'sdk'), '-lfoo']
        reference = self.expect_reference('bald', [main], flags)
        self.executes(reference, 42)
        output, _ = self.compare('bald', [main], flags)
        self.executes(output, 42)
        self.compare('bald', [main], [*flags, '-nostdlib'], success=False)
        self.expect_reference('bald', [main], [*flags, '-nostdlib'], success=False)
        for value in [11, 27]:
            self.archive('user/libfoo.a', value)
            chosen = [*flags, '-L'+str(self.root/'user')]
            reference = self.expect_reference('bald', [main], chosen)
            output, _ = self.compare('bald', [main], chosen)
            self.executes(reference, value)
            self.executes(output, value)
        self.expect_reference('ld.lld', [main], flags, success=False)
        self.compare('ld.lld', [main], flags, success=False)
        # Reuse the existing ELF target probe for an unprefixed cross link,
        # including a native byte filename. Host defaults cannot find this archive.
        cross = self.obj('arm-main', '.text\n.globl _start\n_start: bl foo\nret\n', 'aarch64-linux-gnu')
        member = self.obj('arm-member', '.text\n.globl foo\nfoo: ret\n', 'aarch64-linux-gnu')
        library = self.root/'sdk/usr/lib/aarch64-linux-gnu/libfoo.a'
        library.parent.mkdir(parents=True)
        self.checked(['llvm-ar', 'rcs', library, member])
        if os.name == 'posix':
            native = self.root/os.fsdecode(b'arm-main\xff.o')
            native.write_bytes(cross.read_bytes())
            cross = native
        cross_flags = ['--sysroot='+str(self.root/'sdk'), '-lfoo']
        self.expect_reference('ld.lld', [cross], ['-m', 'aarch64linux', '-L'+str(library.parent), *cross_flags])
        if not REFERENCE_ONLY:
            output, _ = self.compare('bald', [cross], cross_flags)
            self.assertEqual(struct.unpack_from('<H', output.read_bytes(), 18)[0], 183)

    def test_elf_F426_freebsd_emulations_stamp_the_osabi(self):
        cases = [('elf_i386_fbsd', 'i386-linux-gnu'), ('elf_x86_64_fbsd', 'x86_64-linux-gnu'),
                 ('elf32ppc_fbsd', 'powerpc-linux-gnu'), ('elf64ppc_fbsd', 'powerpc64-linux-gnu'),
                 ('elf64lppc_fbsd', 'powerpc64le-linux-gnu'), ('elf_amd64', 'x86_64-linux-gnu')]
        for emulation, target in cases:
            obj = self.obj('input', '.data\n.globl value\n.hidden value\nvalue: .long 42\n', target)
            flags = ['-shared', '-m', emulation]
            reference = self.expect_reference('ld.lld', [obj], flags)
            output, _ = self.compare('ld.lld', [obj], flags)
            expected = 9 if emulation.endswith('_fbsd') else 0
            self.assertEqual(reference.read_bytes()[7], expected)
            self.assertEqual(output.read_bytes()[7], expected)

    def test_elf_F427_nested_groups_rescan_the_outer_group(self):
        main = self.start(call=True)
        a = self.obj('a', '.text\n.globl foo\nfoo: jmp bar\n')
        b = self.obj('b', '.text\n.globl bar\nbar: jmp baz\n')
        c = self.obj('c', '.text\n.globl baz\nbaz: mov $42,%eax\nret\n')
        for name, obj in [('a', a), ('b', b), ('c', c)]:
            self.checked(['llvm-ar', 'rcs', self.root/(name+'.a'), obj])
        for closed in [True, False]:
            flags = ['-static', '--start-group', 'c.a', '--start-group', 'a.a', 'b.a', '--end-group']
            if closed:
                flags += ['--end-group']
            reference = self.expect_reference('bald', [main], flags)
            output, _ = self.compare('bald', [main], flags)
            self.executes(reference, 42)
            self.executes(output, 42)
        self.expect_reference('ld.lld', [main], flags, success=False)
        self.compare('ld.lld', [main], flags, success=False)

    def test_elf_F428_verbose_script_is_usable_for_executable_pie_and_shared(self):
        main = self.start()
        for options in [[], ['-pie'], ['-shared'], ['-m', 'elf_i386']]:
            result = self.info('bald', *options, '--verbose')
            self.assertEqual(result.returncode, 0, result.stderr)
            text = result.stdout.decode()
            blocks = text.split('==================================================')
            self.assertGreaterEqual(len(blocks), 3)
            script = blocks[1].strip()+'\n'
            self.assertIn('OUTPUT_FORMAT', script)
            self.assertIn('SECTIONS', script)
            self.assertIn('SEARCH_DIR', script)
            path = self.root/'default.ld'
            path.write_text(script)
            obj = main if not options or options[0] != '-m' else self.obj('i386', '.text\n.globl _start\n_start: mov $1,%eax\nmov $42,%ebx\nint $0x80\n', 'i386-linux-gnu')
            flags = [*options]
            if options == ['-pie']:
                flags += ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
            natural, _ = self.compare('bald', [obj], flags)
            natural_facts = elf(natural)
            output, _ = self.compare('bald', [obj], [*flags, '-T', str(path)])
            scripted = elf(output)
            self.assertEqual(struct.unpack_from('<H', scripted['data'], 16), struct.unpack_from('<H', natural_facts['data'], 16))
            self.assertEqual(scripted['bits'], natural_facts['bits'])
            self.assertEqual(len(scripted['sections']['.text'][1]), len(natural_facts['sections']['.text'][1]))
            if '.data' in scripted['sections']:
                self.assertEqual(scripted['sections']['.data'][1], natural_facts['sections']['.data'][1])
            if options == ['-shared']:
                self.assertEqual(min(p[3] for p in scripted['programs'] if p[0] == 1), 0)
            elif options != ['-m', 'elf_i386']:
                self.executes(output, 42)
        for options in [['--print-output-format', '-m', 'elf_i386'], ['-m', 'elf_i386', '--print-output-format'], ['--oformat=elf32-i386', '--print-output-format']]:
            result = self.info('bald', *options)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), b'elf32-i386')

    def test_elf_F429_gnu_unique_abbreviations_and_ambiguity(self):
        main = self.start()
        flags = ['-static', '--whole-arch', '--no-whole-arch', '--export-dyn', '--gc-sec',
                 '--as-need', '--no-as-need', '--hash-st=gnu', '--build=sha1', '--allow-shlib', '--start-gr', '--end-gr']
        reference = self.expect_reference('bald', [main], flags)
        output, _ = self.compare('bald', [main], flags)
        self.executes(reference, 42)
        self.executes(output, 42)
        self.expect_reference('bald', [main], ['--dyn'], success=False)
        self.compare('bald', [main], ['--dyn'], success=False)
        self.expect_reference('ld.lld', [main], ['--gc-sec'], success=False)
        self.compare('ld.lld', [main], ['--gc-sec'], success=False)

    def test_elf_F430_static_link_rejects_dso_after_Bdynamic(self):
        main = self.start(call=True)
        obj = self.obj('dynamic', '.text\n.globl foo\nfoo: mov $99,%eax\nret\n')
        directory = self.root/'dynamic'
        directory.mkdir()
        self.checked(['ld', '-shared', obj, '-o', directory/'libfoo.so'])
        self.archive('later/libfoo.a', 11)
        flags = ['-Bdynamic', '-L'+str(directory), '-L'+str(self.root/'later'), '-lfoo']
        self.expect_reference('bald', ['-static', main], flags, success=False)
        self.compare('bald', ['-static', main], flags, success=False)
        static_flags = ['-static', '-Bdynamic', '-Bstatic', '-L'+str(directory), '-L'+str(self.root/'later'), '-lfoo']
        reference = self.expect_reference('bald', [main], static_flags)
        output, _ = self.compare('bald', [main], static_flags)
        self.executes(reference, 11)
        self.executes(output, 11)

    def test_elf_F430_plugin_libraries_inherit_final_Bstatic(self):
        if not shutil.which('gcc') or os.uname().machine != 'x86_64':
            self.skipTest('requires host x86-64 GCC LTO')
        plugin = Path(self.checked(['gcc', '--print-file-name=liblto_plugin.so']).decode().strip())
        if not plugin.is_file():
            self.skipTest('requires GCC linker plugin')
        source = self.root/'plugin.c'
        source.write_text('char buf[4096];\nint main(int c, char **v) {\n'
                          'for (int i=0;i<4096;i++) buf[i]=c; return buf[100]+2; }\n')
        obj = self.root/'plugin.o'
        self.checked(['gcc', '-O2', '-flto', '-c', source, '-o', obj])
        toolchain = self.root/'toolchain'
        toolchain.mkdir()
        (toolchain/'ld').symlink_to(self.binary)
        for reference in [True, False]:
            flags = [] if reference or REFERENCE_ONLY else ['-B'+str(toolchain)+'/']
            output = self.root/('plugin-reference' if reference else 'plugin-candidate')
            result = self.tool(['gcc', *flags, '-O2', '-flto', '-no-pie', '-static-libgcc',
                                '-o', output, obj, '-Wl,-Bstatic', '-Wl,--trace'])
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            trace = result.stdout + result.stderr
            self.assertIn(b'libc.a', trace)
            self.assertNotIn(b'.so', trace)
            self.assertNotIn(3, [row[0] for row in elf(output)['programs']])  # PT_INTERP
            self.executes(output, 3)

    def test_elf_F430_dependent_libraries_use_final_search_state(self):
        main = self.obj('dependent', '.text\n.globl _start\n_start: call foo\n'
                        'mov %eax,%edi\nmov $60,%eax\nsyscall\n'
                        '.section .deplibs,"MS",@llvm_dependent_libraries,1\n.asciz "foo"\n')
        obj = self.obj('dynamic', '.text\n.globl foo\nfoo: mov $99,%eax\nret\n')
        self.checked(['ld', '-shared', obj, '-o', self.root/'libfoo.so'])
        self.archive('libfoo.a', 11)
        # GNU ld ignores .deplibs; LLVM is the reference for this supported
        # GNU-frontend extension. Toggle after the last input in both directions.
        for prefix, suffix, dynamic in [([], ['-Bstatic'], False),
                                        (['-Bstatic'], ['-Bdynamic'], True),
                                        ([], ['--push-state', '-Bstatic', '--pop-state'], True)]:
            for mode in ['bald', 'ld.lld']:
                inputs = [*prefix, main]
                flags = ['-L'+str(self.root), *suffix]
                reference = self.expect_reference('ld.lld', inputs, flags)
                output, _ = self.compare(mode, inputs, flags)
                for image in [reference, output]:
                    self.assertEqual('.dynamic' in elf(image)['sections'], dynamic)
                    if not dynamic:
                        self.executes(image, 11)

    def test_elf_F431_version_is_recognisable_to_kernel_and_GCC(self):
        for mode in ['bald', 'ld.lld']:
            result = self.info(mode, '--version')
            self.assertEqual(result.returncode, 0, result.stderr)
            line = result.stdout.decode().splitlines()[0]
            if mode == 'bald':
                self.assertTrue(line.startswith('GNU ld '), line)
                match = re.search(r' ([0-9]+)\.([0-9]+)(?:\.[0-9]+)?$', line)
                self.assertIsNotNone(match, line)
                self.assertGreaterEqual(tuple(map(int, match.groups())), (2, 17))
            else:
                self.assertRegex(line, r'\bLLD [0-9]+\.[0-9]+')
            main = self.start()
            reference = self.expect_reference(mode, [main], ['-v'])
            output, _ = self.compare(mode, [main], ['-v'])
            self.executes(reference, 42)
            self.executes(output, 42)

    def test_elf_F432_map_percent_uses_output_path(self):
        main = self.start()
        for mode in ['bald', 'ld.lld']:
            flags = ['-Map=%.map']
            reference = self.expect_reference(mode, [main], flags)
            expected_reference = Path(str(reference)+'.map') if mode == 'bald' else self.root/'%.map'
            self.assertTrue(expected_reference.is_file())
            expected_reference.unlink()
            output, _ = self.compare(mode, [main], flags)
            expected = Path(str(output)+'.map') if mode == 'bald' else self.root/'%.map'
            self.assertTrue(expected.is_file())
            self.assertIn('_start', expected.read_text())

    def test_elf_F433_help_feature_probes_match_accepted_options(self):
        options = ['--build-id', '--sysroot', '--as-needed', '--eh-frame-hdr', '--hash-style',
                   '--no-whole-archive', 'plugin', '--compress-debug-sections', '--push-state',
                   '--enable-new-dtags', '--dependency-file']
        main = self.start()
        for mode in ['bald', 'ld.lld']:
            result = self.info(mode, '--help')
            self.assertEqual(result.returncode, 0, result.stderr)
            for option in options:
                self.assertIn(option.encode(), result.stdout, option)
            flags = ['--build-id', '--sysroot=', '--as-needed', '--eh-frame-hdr', '--hash-style=gnu',
                     '--no-whole-archive', '--compress-debug-sections=zlib', '--push-state', '--pop-state', '--enable-new-dtags']
            self.expect_reference(mode, [main], flags)
            output, _ = self.compare(mode, [main], flags)
            self.executes(output, 42)

    def test_elf_F434_program_defaults_and_LDEMULATION_change_target(self):
        blob = self.root/'blob.bin'
        blob.write_bytes(b'firmware\0\xff')
        for program, emulation, machine, bits in [('aarch64-linux-gnu-ld', 'aarch64linux', 183, 64), ('riscv64-linux-gnu-ld.lld', 'elf64lriscv', 243, 64), ('i686-linux-gnu-ld', 'elf_i386', 3, 32)]:
            (self.root/program).symlink_to(self.binary)
            flags = ['-r', '-b', 'binary', 'blob.bin']
            reference = self.expect_reference('ld.lld', [], ['-m', emulation, *flags])
            if REFERENCE_ONLY:
                output = reference
            else:
                output, _ = self.compare(program, [], flags)
            data = output.read_bytes()
            self.assertEqual(struct.unpack_from('<H', data, 18)[0], machine)
            self.assertEqual(32 if data[4] == 1 else 64, bits)
        # PE -r output remains explicitly unsupported, but its configured
        # machine and informational target must still follow the driver name.
        gnu_pe = os.environ.get('BALD_REFERENCE_PE_GNU', 'x86_64-w64-mingw32-ld')
        for program, emulation in [('i686-w64-mingw32-ld', 'i386pe'), ('x86_64-w64-mingw32-ld', 'i386pep')]:
            (self.root/program).symlink_to(self.binary)
            for flags in [['--print-output-format'], ['-r', '--print-output-format']]:
                reference = self.tool([gnu_pe, '-m', emulation, *flags])
                self.assertEqual(reference.returncode, 0, reference.stderr)
                if not REFERENCE_ONLY:
                    actual = self.tool([self.root/program, *flags])
                    self.assertEqual(actual.returncode, 0, actual.stderr)
                    self.assertEqual(actual.stdout, reference.stdout)
        # Reuse identity must include environment defaults, even when the arch
        # stays fixed and only the output OSABI changes.
        for emulation, osabi in [('elf_x86_64', 0), ('elf_x86_64_fbsd', 9), ('elf_x86_64', 0), ('elf_i386', 0)]:
            self.environment = {'LDEMULATION': emulation}
            flags = ['-r', '-b', 'binary', 'blob.bin']
            reference = self.expect_reference('ld.lld', [], ['-m', emulation, *flags])
            if not emulation.endswith('_fbsd'):
                self.expect_reference('bald', [], flags)
            output = reference if REFERENCE_ONLY else self.compare('bald', [], flags)[0]
            self.assertEqual(output.read_bytes()[7], osabi)
            self.assertEqual(output.read_bytes()[4], reference.read_bytes()[4])
        obj = self.obj('shared', '.data\n.globl value\nvalue: .long 42\n')
        for emulation, osabi in [('elf_x86_64', 0), ('elf_x86_64_fbsd', 9), ('elf_x86_64', 0)]:
            self.environment = {'LDEMULATION': emulation}
            reference = self.expect_reference('ld.lld', [obj], ['-m', emulation, '-shared'])
            output = reference if REFERENCE_ONLY else self.compare('bald', [obj], ['-shared'])[0]
            self.assertEqual(output.read_bytes()[7], osabi)
        self.environment = {'LDEMULATION': 'bogus'}
        flags = ['-m', 'elf_x86_64', '-r', '-b', 'binary', 'blob.bin']
        output, _ = self.compare('bald', [], flags)
        self.assertEqual(output.read_bytes()[4], 2)

    def test_elf_F435_positional_script_and_defsym_follow_argument_order(self):
        main = self.obj('start', '.text\n.globl _start\n_start: mov $sy,%edi\nmov $60,%eax\nsyscall\n')
        script = self.root/'symbols.ld'
        for assignment in [0x1234, 0x1259]:
            script.write_text(f'sy = {assignment};\n')
            for late in [True, False]:
                flags = [str(script), '--defsym=sy=7'] if late else ['--defsym=sy=7', str(script)]
                reference = self.expect_reference('bald', [main], flags)
                output, _ = self.compare('bald', [main], flags)
                expected = 7 if late else assignment & 255
                self.executes(reference, expected)
                self.executes(output, expected)

    def test_elf_F436_empty_sysroot_keeps_equals_paths_absolute(self):
        main = self.start(call=True)
        archive = self.archive('libraries/libfoo.a')
        script = self.root/'inputs.ld'
        script.write_text('INPUT(='+str(archive)+')\n')
        for mode in ['bald', 'ld.lld']:
            for inputs, flags in [([main], ['--sysroot=', '-L='+str(archive.parent), '-lfoo']),
                                  ([main, '='+str(archive)], ['--sysroot=']),
                                  ([main, script], ['--sysroot='])]:
                # LLVM 23 lacks GNU's positional '=...' spelling; GNU remains
                # the oracle for that accepted native-Bald extension.
                oracle = 'bald' if any(str(item).startswith('=') for item in inputs) else mode
                reference = self.expect_reference(oracle, inputs, flags)
                if REFERENCE_ONLY and oracle != mode:
                    output = reference
                else:
                    output, _ = self.compare(mode, inputs, flags)
                self.executes(reference, 42)
                self.executes(output, 42)


def load_tests(loader, tests, pattern):
    if not TEST_FORMAT:
        return tests
    if TEST_FORMAT not in {'elf', 'macho', 'pe', 'wasm'}:
        raise ValueError('BALD_TEST_FORMAT must be elf, macho, pe or wasm')
    return tests if TEST_FORMAT == 'elf' else unittest.TestSuite()


if __name__ == '__main__':
    Arguments.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
