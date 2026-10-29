#!/usr/bin/env python3
"""Independent PE witnesses for F1189..F1228 in the next fifty slice."""
from pathlib import Path
import os
import struct
import sys
import unittest

from correctness_completion_support import Audit
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


def arms():
    return [True] if REFERENCE_ONLY else [True, False]


def pe(path):
    data = path.read_bytes()
    at = struct.unpack_from('<I', data, 60)[0]
    coff, opt = at + 4, at + 24
    count, optional = struct.unpack_from('<H', data, coff + 2)[0], struct.unpack_from('<H', data, coff + 16)[0]
    sections = {}
    for i in range(count):
        off = opt + optional + i * 40
        name = data[off:off + 8].split(b'\0', 1)[0].decode()
        virtual, rva, size, raw = struct.unpack_from('<4I', data, off + 8)
        sections[name] = (virtual, rva, data[raw:raw + size], raw)
    return {'data': data, 'entry': struct.unpack_from('<I', data, opt + 16)[0],
            'symbols': struct.unpack_from('<I', data, coff + 12)[0],
            'dll': bool(struct.unpack_from('<H', data, coff + 18)[0] & 0x2000),
            'versions': struct.unpack_from('<6H', data, opt + 40),
            'subsystem': struct.unpack_from('<H', data, opt + 68)[0], 'sections': sections}


class PE(Audit):
    target = 'x86_64-pc-windows-msvc'

    def link(self, flavor, objects, flags=(), **kwargs):
        kwargs['reference'] = kwargs.get('reference', False) or REFERENCE_ONLY
        return super().link(flavor, objects, flags, **kwargs)

    base = ['/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/timestamp:0']

    def tool(self, args, cache=False):
        previous = os.environ.get('WINEDEBUG')
        os.environ['WINEDEBUG'] = '-all'
        try:
            return super().tool(args, cache)
        finally:
            if previous is None:
                os.environ.pop('WINEDEBUG', None)
            else:
                os.environ['WINEDEBUG'] = previous

    def cobj(self, name, text, target=None, flags=(), gcc=False):
        source = self.root / (name + '.c')
        source.write_text(text + '\n')
        output = source.with_suffix('.obj')
        command = ['x86_64-w64-mingw32-gcc'] if gcc else ['clang', '--target=' + (target or self.target)]
        self.checked([*command, '-O1', '-c', *flags, source, '-o', output])
        return output

    def ok(self, objects, flags=(), flavor='lld-link', reference=False, output='out.exe', warm=False):
        base = self.base if flavor == 'lld-link' else ['-m', 'i386pep', '-e', 'mainCRTStartup', '--subsystem', 'console']
        result, image = self.link(flavor, objects, [*base, *flags], reference=reference, output=output, warm=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image, result.stderr.decode(errors='replace')

    def exports(self, image):
        return self.checked(['llvm-readobj', '--coff-exports', image]).decode()

    def wine(self, image, expected):
        self.assertEqual(self.tool(['/usr/lib/wine/wine64', image]).returncode, expected)

    def test_F1189_empty_and_nonempty_bss_merged_tails(self):
        for target in [self.target, 'aarch64-pc-windows-msvc']:
            first = self.cobj('first', 'static char arena[1<<20]; char *get(void){return arena;}', target)
            second = self.cobj('second', 'char *get(void); int g=3; int mainCRTStartup(void){return get()[5]+g;}', target)
            third = self.cobj('third', 'char next[160000];', target)
            for reference in arms():
                image, _ = self.ok([first, second, third], reference=reference)
                facts = pe(image)
                self.assertLess(len(facts['data']), 16384)
                self.assertGreater(sum(v[0] for v in facts['sections'].values()), 1200000)
                if target == self.target:
                    self.wine(image, 3)

    def test_F1190_Xlink_unknown_warns_and_known_options_apply(self):
        obj = self.cobj('entry', 'int mainCRTStartup(void){return 7;}')
        for flavor in ['ld.lld', 'bald']:
            for option in ['-unknownopt', '-unknownopt:x']:
                for reference in (arms() if flavor == 'ld.lld' else ([] if REFERENCE_ONLY else [False])):
                    image, warning = self.ok([obj], ['--Xlink=' + option], flavor, reference)
                    self.assertIn('ignoring unknown argument', warning)
                    self.assertIn('unknownopt', warning)
                    self.wine(image, 7)
            if flavor != 'bald' or not REFERENCE_ONLY:
                image, _ = self.ok([obj], ['--Xlink=-subsystem:windows'], flavor)
                self.assertEqual(pe(image)['subsystem'], 2)

    def test_F1191_explicit_REF_disables_incremental_layout(self):
        obj = self.cobj('entry', 'int mainCRTStartup(void){return 17;} int unused(void){return 9;}', flags=['-ffunction-sections'])
        for reference in arms():
            ordinary, _ = self.ok([obj], ['/opt:ref'], reference=reference, output='ordinary.exe')
            expected = ordinary.read_bytes()
            for flags in [['/incremental', '/opt:ref'], ['/opt:ref', '/incremental']]:
                image, warning = self.ok([obj], flags, reference=reference)
                self.assertIn("ignoring '/incremental' because REF is enabled", warning)
                self.assertEqual(image.read_bytes(), expected)
                self.assertLess(len(expected), 16384)
                self.wine(image, 17)
        if not REFERENCE_ONLY:
            self.compare('lld-link', [obj], [*self.base, '/opt:ref'])

    def test_F1199_DLL_kind_does_not_imply_GNU_auto_exports(self):
        obj = self.cobj('dll', 'int DllMainCRTStartup(void*a,unsigned b,void*c){return 1;} int foo(void){return 3;}', target='x86_64-w64-mingw32')
        for flag, exported in [('--dll', False), ('--shared', True)]:
            for reference in arms():
                image, _ = self.ok([obj], [flag, '-e', 'DllMainCRTStartup'], 'bald', reference)
                self.assertTrue(pe(image)['dll'])
                self.assertEqual('Name: foo' in self.exports(image), exported)
        for flags in [['--dll', '--export-all-symbols'], ['--shared', '--dll'], ['--dll', '--shared']]:
            image, _ = self.ok([obj], [*flags, '-e', 'DllMainCRTStartup'], 'bald')
            self.assertIn('Name: foo', self.exports(image))
        if not REFERENCE_ONLY:
            # The native GNU oracle above also controls LTO's pre-codegen roots:
            # keeping the old shared-mode roots would unnecessarily preserve foo.
            for mode in ['full', 'thin']:
                bitcode = self.cobj(mode, 'int DllMainCRTStartup(void*a,unsigned b,void*c){return 1;} int foo(void){return 3;}',
                                    target='x86_64-w64-mingw32', flags=['-flto=' + mode])
                for flags, exported in [(['--dll'], False), (['--shared'], True),
                                        (['--dll', '--export-all-symbols'], True)]:
                    image, _ = self.ok([bitcode], [*flags, '-e', 'DllMainCRTStartup'], 'bald')
                    self.assertEqual('Name: foo' in self.exports(image), exported, (mode, flags))

    def test_F1200_Mingw_LLD_debug_strip_wins_in_either_order(self):
        obj = self.cobj('entry', 'int value=7; int mainCRTStartup(void){return value;}', target='x86_64-w64-mingw32', flags=['-g'])
        for flavor in ['ld.lld', 'bald']:
            for flags in [['-S', '-s'], ['-s', '-S'], ['-s'], ['-S']]:
                seen = []
                for reference in arms():
                    image, _ = self.ok([obj], flags, flavor, reference)
                    facts = pe(image)
                    seen.append(facts['symbols'] != 0)
                    self.assertFalse(any(n.startswith('.debug') for n in facts['sections']))
                    self.wine(image, 7)
                if len(seen) == 2:
                    self.assertEqual(seen[0], seen[1])
                self.assertEqual(seen[0], '-S' in flags if flavor == 'ld.lld' else flags[-1] == '-S')

    def test_F1203_out_of_range_AMD64_REL32_wraps_only_in_LLD_modes(self):
        obj = self.obj('far', '.text\n.globl mainCRTStartup\nmainCRTStartup:lea far(%rip),%rax\nret\n.section .bigd,"dw"\n.zero 16\n.globl far\nfar:.long 1\n', self.target)
        huge = self.obj('huge', '.section .huge,"bw"\n.zero 0x90000000\n', self.target)
        layout = self.root / 'layout.txt'
        layout.write_text('.text\n.huge\n.bigd\n')
        for flavor in ['lld-link', 'ld.lld']:
            flags = ['/sectionlayout:' + str(layout)] if flavor == 'lld-link' else ['--Xlink=-sectionlayout:' + str(layout)]
            for reference in arms():
                image, _ = self.ok([obj, huge], flags, flavor, reference)
                facts = pe(image)
                rva, text = facts['sections']['.text'][1:3]
                target = facts['sections']['.bigd'][1] + 16
                self.assertGreater(target - rva, 1 << 31)
                self.assertEqual(struct.unpack_from('<I', text, 3)[0], (target - rva - 7) & 0xffffffff)
                self.assertLess(len(facts['data']), 16384)
        if not REFERENCE_ONLY:
            # The shared field writer must keep GNU's signed-reach check for
            # real section targets as well as the absolute-symbol oracle below.
            result, _ = self.link('bald', [obj, huge], ['-m', 'i386pep', '-e', 'mainCRTStartup',
                                                     '--Xlink=-sectionlayout:' + str(layout)])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('truncated', result.stderr.decode())
        absolute = self.obj('absolute', '.text\n.globl mainCRTStartup,far\nmainCRTStartup:lea far(%rip),%rax\nret\n', self.target)
        raw = bytearray(absolute.read_bytes())
        table, count = struct.unpack_from('<2I', raw, 8)
        for index in range(count):
            at = table + index * 18
            if raw[at:at + 8].split(b'\0', 1)[0] == b'far':
                struct.pack_into('<Ih', raw, at + 8, 0x90000000, -1)
                break
        else:
            self.fail('fixture far symbol missing')
        absolute.write_bytes(raw)
        for reference in arms():
            result, _ = self.link('bald', [absolute], ['-m', 'i386pep', '-e', 'mainCRTStartup'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertRegex(result.stderr.decode(), 'truncated|exceeds|relocation')

    def test_F1208_GNU_collects_ordinary_data_and_honors_KEEP_roots(self):
        obj = self.cobj('gc', '''int dead_data=12345; const char dead_ro[]="unique-dead-data-marker";
int kept=7; int mainCRTStartup(void){return kept;} int dead_function(void){return 9;}
int rooted=42; static void hook(void){rooted++;}
__attribute__((section(".CRT$XCU"),used)) void(*init_hook)(void)=hook;
__attribute__((section(".tls$AAA"),used)) int tls_root=99;
''', gcc=True, flags=['-ffunction-sections', '-fdata-sections', '-fno-asynchronous-unwind-tables'])
        for flavor in ['bald', 'ld.lld']:
            for reference in arms():
                image, _ = self.ok([obj], ['--gc-sections'], flavor, reference)
                facts = pe(image)
                symbols = self.checked(['llvm-nm', image]).decode()
                if flavor == 'bald':
                    self.assertNotIn(b'unique-dead-data-marker', facts['data'])
                    for dead in ['dead_data', 'dead_ro', 'dead_function']:
                        self.assertFalse(any(line.split()[-1] == dead and line.split()[-2] not in ['U', '?']
                                             for line in symbols.splitlines() if len(line.split()) >= 2), symbols)
                    self.assertNotIn(b'GCC:', facts['data'])
                else:
                    self.assertIn(b'unique-dead-data-marker', facts['data'])
                self.assertIn('rooted', symbols)
                if flavor == 'bald':
                    self.assertIn('.CRT', facts['sections'])
                self.assertIn('.tls', facts['sections'])
                self.wine(image, 7)
        unwind = self.cobj('unwind', 'int dead(void){return 9;} int mainCRTStartup(void){return 17;}', gcc=True, flags=['-ffunction-sections'])
        for reference in arms():
            image, _ = self.ok([unwind], ['--gc-sections'], 'bald', reference)
            self.assertIn('.pdata', pe(image)['sections'])
            self.assertIn('.xdata', pe(image)['sections'])

    def test_F1212_explicit_a_out_is_preserved_for_EXE_and_DLL(self):
        obj = self.cobj('first', '__declspec(dllexport) int mainCRTStartup(void){return 23;}')
        for dll in [False, True]:
            for reference in arms():
                for path in ['a.out', 'a.lib', 'first.exe', 'first.dll', 'first.lib']:
                    (self.root / path).unlink(missing_ok=True)
                driver = reference_lld('lld-link') if reference else self.root / 'lld-link'
                self.checked([driver, *self.base, '/out:a.out', *(['/dll'] if dll else ['/noimplib']), obj])
                self.assertTrue((self.root / 'a.out').is_file())
                self.assertEqual((self.root / 'a.lib').exists(), dll)
                self.assertFalse((self.root / ('first.dll' if dll else 'first.exe')).exists())

    def test_F1213_GNU_and_Mingw_default_to_a_exe(self):
        obj = self.cobj('entry', 'int mainCRTStartup(void){return 17;}')
        for flavor in ['bald', 'ld.lld']:
            for reference in arms():
                for path in ['a.out', 'a.exe']:
                    (self.root / path).unlink(missing_ok=True)
                driver = ('x86_64-w64-mingw32-ld' if flavor == 'bald' else reference_lld('ld.lld')) if reference else self.root / flavor
                self.checked([driver, '-m', 'i386pep', '-e', 'mainCRTStartup', obj])
                self.assertTrue((self.root / 'a.exe').is_file())
                self.assertFalse((self.root / 'a.out').exists())
                self.wine(self.root / 'a.exe', 17)
                self.checked([driver, '-m', 'i386pep', '-e', 'mainCRTStartup', obj, '-o', 'a.out'])
                self.assertTrue((self.root / 'a.out').is_file())

    def test_F1214_GNU_Mingw_tooldir_sysroot_L_precedence_and_nostdlib(self):
        obj = self.cobj('entry', 'int fromlib(void); int mainCRTStartup(void){return fromlib();}')
        libobj = self.cobj('provider', 'int fromlib(void){return 23;}')
        override = self.cobj('override', 'int fromlib(void){return 37;}')
        sysroot = self.root / 'sysroot'
        tooldir = sysroot / 'usr/x86_64-w64-mingw32/lib'
        tooldir.mkdir(parents=True)
        custom = self.root / 'custom'
        custom.mkdir()
        for directory, member in [(tooldir, libobj), (custom, override)]:
            self.checked(['llvm-ar', 'rcs', directory / 'libfixture.a', member])
        alias = self.root / 'x86_64-w64-mingw32-ld'
        alias.symlink_to(self.binary)
        for reference in arms():
            driver = 'x86_64-w64-mingw32-ld' if reference else alias
            image = self.root / 'tooldir.exe'
            # The installed GNU cross linker has an absolute configured tooldir;
            # prove ordinary default search with its real installed import library.
            self.checked([driver, '-e', 'mainCRTStartup', obj, libobj, '-lkernel32', '-o', image])
            self.wine(image, 23)
            for extra in [['-L' + str(custom)], ['-nostdlib', '-L' + str(custom)]]:
                self.checked([driver, '--sysroot=' + str(sysroot), '-e', 'mainCRTStartup', *extra, obj, '-lfixture', '-o', image])
                self.wine(image, 37)
            result = self.tool([driver, '--sysroot=' + str(sysroot), '-nostdlib', '-e', 'mainCRTStartup', obj, '-lfixture', '-o', 'missing.exe'])
            self.assertNotEqual(result.returncode, 0)
        if not REFERENCE_ONLY:
            image = self.root / 'sysroot.exe'
            self.checked([alias, '--sysroot=' + str(sysroot), '-e', 'mainCRTStartup', obj, '-lfixture', '-o', image])
            self.wine(image, 23)

    def test_F1219_dependencies_create_default_manifest_and_retained_replay(self):
        dependency = "type='win32' name='Fixture.Dependency' version='6.0.0.0'"
        plain = self.cobj('plain', 'int mainCRTStartup(void){return 7;}')
        annotated = self.cobj('annotated', '#pragma comment(linker, "\\\"/manifestdependency:' + dependency + '\\\"")\nint mainCRTStartup(void){return 7;}')
        for obj, extra in [(plain, ['/manifestdependency:' + dependency]), (annotated, [])]:
            for reference in arms():
                for manifest in self.root.glob('*.manifest'):
                    manifest.unlink()
                image, _ = self.ok([obj], extra, reference=reference)
                manifest = Path(str(image) + '.manifest')
                self.assertTrue(manifest.is_file())
                xml = manifest.read_bytes()
                self.assertIn(b'Fixture.Dependency', xml)
                self.assertIn(b'trustInfo', xml)
                self.ok([obj], [*extra, '/manifest:no'], reference=reference, output='disabled.exe')
                self.assertFalse((self.root / 'disabled.exe.manifest').exists())
                self.ok([obj], [*extra, '/manifest:embed'], reference=reference, output='embedded.exe')
                self.assertFalse((self.root / 'embedded.exe.manifest').exists())
        if REFERENCE_ONLY:
            return
        for _ in range(2):
            image, _ = self.ok([annotated], warm=True)
            expected = Path(str(image) + '.manifest').read_bytes()
        Path(str(image) + '.manifest').unlink()
        _, route = self.ok([annotated], warm=True)
        self.assertEqual(Path(str(image) + '.manifest').read_bytes(), expected)
        self.assertIn('null-link', route)
        bitcode = self.cobj('retained-directive', '#pragma comment(linker, "\\\"/manifestdependency:' + dependency + '\\\"")\nint mainCRTStartup(void){return 7;}', flags=['-flto=thin'])
        for _ in range(2):
            # LTO may require a full retained link; its late-emitted directives
            # still have to recreate the implicit side output correctly.
            image, _ = self.ok([bitcode], output='bitcode.exe', warm=True)
            self.assertEqual(Path(str(image) + '.manifest').read_bytes(), expected)
            Path(str(image) + '.manifest').unlink()

    def test_F1220_empty_Mingw_LLD_entry_is_noentry(self):
        for text in ['int foo(void){return 3;}', 'int DllMainCRTStartup(void*a,unsigned b,void*c){return 1;}']:
            obj = self.cobj('dll', text, target='x86_64-w64-mingw32')
            for entry in [['-e', ''], ['--entry=']]:
                for reference in arms():
                    image, _ = self.ok([obj], ['--shared', *entry], 'ld.lld', reference)
                    self.assertEqual(pe(image)['entry'], 0)
                    result, _ = self.link('ld.lld', [obj], ['-m', 'i386pep', *entry], reference=reference)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('noentry', result.stderr.decode().lower())

    def test_F1228_bare_subsystem_resets_only_implicit_versions(self):
        obj = self.cobj('entry', 'int mainCRTStartup(void){return 7;}')
        rows = [
            ['--subsystem=console:6.1', '--subsystem=windows'],
            ['--subsystem=console:6.1', '--major-subsystem-version=7', '--subsystem=windows'],
            ['--minor-subsystem-version=3', '--subsystem=console:6.1', '--subsystem=windows'],
            ['--subsystem=console:6.1', '--subsystem=windows', '--major-subsystem-version=7'],
        ]
        for flags in rows:
            values = []
            for reference in arms():
                image, _ = self.ok([obj], flags, 'ld.lld', reference)
                facts = pe(image)
                self.assertEqual(facts['subsystem'], 2)
                values.append(facts['versions'])
            if len(values) == 2:
                self.assertEqual(*values)
        image, _ = self.ok([obj], rows[0], 'ld.lld')
        self.assertEqual(pe(image)['versions'][0:2], (6, 0))
        self.assertEqual(pe(image)['versions'][4:6], (6, 0))


if __name__ == '__main__':
    unittest.main()
