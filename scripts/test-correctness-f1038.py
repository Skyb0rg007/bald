#!/usr/bin/env python3
"""F1038: real BB address maps through old and modern LLVMgold.

Pass --new-llvm repeatedly to exercise several modern plugin releases. Compiler
names are discovered under each prefix; a prefix containing only a newer plugin
can use the old prefix's clang, since newer LLVM reads that older bitcode. Both
compatibility sides are required, and no test silently skips absent tools.
"""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from correctness_bb_addr_map import normalize, validate, validate_instructions
from correctness_completion_support import elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--old-llvm', type=Path, default=Path('/usr/lib/llvm-18'))
parser.add_argument('--new-llvm', type=Path, action='append', required=True)
parser.add_argument('--extra-llvm', type=Path, action='append', default=[],
                    help='additional release, including another old or boundary LLVM 19')
parser.add_argument('--baseline', type=Path, help='optional feature-equivalent raw-backend control')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ARGS.bald = ARGS.bald.resolve()
if ARGS.baseline:
    ARGS.baseline = ARGS.baseline.resolve()
ROOTS = [ARGS.old_llvm, *ARGS.new_llvm, *ARGS.extra_llvm]
LIBRARIES = [str(path) for root in ROOTS
             for path in [root / 'lib', root.parent / 'x86_64-linux-gnu'] if path.is_dir()]
ENV = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='',
           LD_LIBRARY_PATH=os.pathsep.join([*LIBRARIES, os.environ.get('LD_LIBRARY_PATH', '')]))
SOURCE = '''
int f(int x) {
  volatile int y=x;
  if(x<0) { y=y*3; return y+11; }
  if(x==0) { y=7; return y; }
  y=y*5; return y-3;
}
int g(int x) {
  volatile int y=x;
  if(x&1) { y=y-5; return y; }
  y=y+9; return y;
}
'''


def plugin_major(root):
    # Use the loaded runtime's public ABI, including pre-16 libLTO fallback.
    program = '''import ctypes,glob,re,sys
p=ctypes.CDLL(sys.argv[1]+"/lib/LLVMgold.so")
f=getattr(p,"LLVMGetVersion",None)
if f:
 a,b,c=ctypes.c_uint(),ctypes.c_uint(),ctypes.c_uint()
 f(ctypes.byref(a),ctypes.byref(b),ctypes.byref(c));print(a.value)
else:
 l=ctypes.CDLL(glob.glob(sys.argv[1]+"/lib/libLTO.so*")[0])
 l.lto_get_version.restype=ctypes.c_char_p
 print(re.search(rb"[0-9]+",l.lto_get_version()).group().decode())
'''
    return int(subprocess.check_output([sys.executable, '-c', program, root], env=ENV))


def compiler(root, major):
    candidates = [root / 'bin/clang', root / f'bin/clang-{major}',
                  Path(shutil.which(f'clang-{major}') or '/nonexistent'),
                  ARGS.old_llvm / 'bin/clang']
    for candidate in candidates:
        if not candidate.is_file():
            continue
        version = subprocess.check_output([candidate, '-dumpversion'], env=ENV, text=True)
        if int(version.split('.')[0]) <= major:
            return candidate
    raise AssertionError(f'no compatible clang for LLVM {major} at {root}')


class BasicBlockLabels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.toolchains = [(root, plugin_major(root)) for root in ROOTS]
        assert 1 <= cls.toolchains[0][1] <= 19, cls.toolchains
        assert all(major >= 20 for _, major in cls.toolchains[1:1 + len(ARGS.new_llvm)]), cls.toolchains
        cls.compilers = {root: compiler(root, major) for root, major in cls.toolchains}
        print('LLVM plugins/compilers:', [(str(root), major, str(cls.compilers[root]))
                                          for root, major in cls.toolchains], flush=True)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-f1038-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.linker = self.root / 'bald'
        self.linker.symlink_to(ARGS.bald)
        self.lld_linker = self.root / 'ld.lld'
        self.lld_linker.symlink_to(ARGS.bald)
        self.env = ENV.copy()
        self.source = self.root / 'f.c'
        self.source.write_text(SOURCE)

    def run_tool(self, command):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=90)
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def checked(self, command):
        result = self.run_tool(command)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result

    def object(self, llvm, mode, source=None):
        output = self.root / f'{llvm.name}-{mode}.o'
        self.checked([self.compilers[llvm], '-O2', f'-flto={mode}', '-c',
                      source or self.source, '-o', output])
        return output

    def link(self, obj, flags, plugin=None, reference=False, baseline=False, shared=True, discover=False):
        output = self.root / ('ref.so' if reference else 'baseline.so' if baseline else 'own.so')
        output.unlink(missing_ok=True)
        binary = (reference_lld('ld.lld') if reference else ARGS.baseline if baseline else
                  self.lld_linker if discover else self.linker)
        command = [binary, *(['-shared'] if shared else []), obj, *flags, '-o', output]
        if not reference:
            command += ['--no-fork', '--threads=1']
        if plugin is not None:
            command += ['-plugin', plugin]
        return self.run_tool(command), output

    def successful(self, pair):
        result, output = pair
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertTrue(output.is_file())
        return output

    def assert_function(self, output):
        self.checked([sys.executable, '-c', '''import ctypes,sys
lib=ctypes.CDLL(sys.argv[1])
for x in (-4,-1,0,1,4):
 assert lib.f(x)==(x*3+11 if x<0 else 7 if x==0 else x*5-3)
 assert lib.g(x)==(x-5 if x&1 else x+9)
''', output])

    def assert_map(self, output):
        records = validate_instructions(output, validate(output, ['f', 'g']))
        self.assertGreaterEqual(len(next(r for r in records if r['name'] == 'f')['blocks']), 3)
        self.assert_function(output)
        return records

    def assert_clean_failure(self, pair):
        result, output = pair
        self.assertEqual(result.returncode, 1, result.stderr.decode(errors='replace'))
        self.assertFalse(output.exists())
        self.assertNotIn(b'Error loading basic block sections', result.stderr)
        self.assertNotIn(b'killed by signal', result.stderr)
        return result

    def test_labels_replacement_and_raw_spellings_emit_full_and_thin_maps(self):
        for llvm, major in self.toolchains:
            for mode in ['full', 'thin']:
                obj = self.object(llvm, mode)
                reference = self.successful(self.link(
                    obj, ['--lto-basic-block-address-map'], reference=True))
                reference_records = self.assert_map(reference)
                baseline_facts = None
                if ARGS.baseline:
                    raw = '-basic-block-sections=labels' if major <= 19 else '-basic-block-address-map'
                    baseline = self.successful(self.link(
                        obj, [f'-plugin-opt={raw}'], llvm / 'lib/LLVMgold.so', baseline=True))
                    self.assert_map(baseline)
                    baseline_facts = normalize(baseline)
                for flags in [['--lto-basic-block-sections=labels'],
                              ['--lto-basic-block-sections', 'labels'],
                              ['--lto-basic-block-address-map'],
                              ['-plugin-opt=-basic-block-sections=labels'],
                              ['-plugin-opt=--basic-block-sections=labels'],
                              ['-plugin-opt=-basic-block-sections', '-plugin-opt=labels'],
                              ['-plugin-opt=-basic-block-address-map'],
                              ['-plugin-opt=--basic-block-address-map=true']]:
                    with self.subTest(major=major, mode=mode, flags=flags):
                        output = self.successful(self.link(obj, flags, llvm / 'lib/LLVMgold.so'))
                        own_records = self.assert_map(output)
                        self.assertEqual({r['name'] for r in own_records},
                                         {r['name'] for r in reference_records})
                        if baseline_facts is not None:
                            self.assertEqual(normalize(output), baseline_facts)

    def test_ld_lld_discovers_each_matching_plugin_from_the_compiler(self):
        for llvm, major in self.toolchains:
            directory = self.root / f'discovery-{major}'
            directory.mkdir()
            shim = directory / 'clang'
            plugin = llvm / 'lib/LLVMgold.so'
            # Extracted distro clang may report a host /lib/LLVMgold.so. Model
            # a normal matching compiler response and require the driver to
            # report exactly that selected plugin, not an unrelated fallback.
            shim.write_text('#!/bin/sh\nif [ "$1" = "-print-file-name=LLVMgold.so" ]; then\n'
                            f' printf "%s\\n" {shlex.quote(str(plugin))}\nelse\n'
                            f' exec {shlex.quote(str(self.compilers[llvm]))} "$@"\nfi\n')
            shim.chmod(0o755)
            self.env['PATH'] = str(directory) + os.pathsep + ENV.get('PATH', '')
            for mode in ['full', 'thin']:
                obj = self.object(llvm, mode)
                for flag in ['--lto-basic-block-sections=labels', '--lto-basic-block-address-map']:
                    with self.subTest(major=major, mode=mode, flag=flag):
                        result, output = self.link(obj, ['--verbose', flag], discover=True)
                        self.assertIn(str(plugin).encode(), result.stderr)
                        self.assert_map(self.successful((result, output)))

    def test_effective_scalar_and_independent_explicit_map_precedence(self):
        for llvm, major in self.toolchains:
            obj = self.object(llvm, 'full')
            for flags, mapped in [
                (['--lto-basic-block-sections=labels', '--lto-basic-block-sections=none'], False),
                (['--lto-basic-block-sections=none', '--lto-basic-block-sections=labels'], True),
                (['--lto-basic-block-sections=all', '--lto-basic-block-sections=labels'], True),
                (['--lto-basic-block-sections=labels', '--lto-basic-block-sections=all'], False),
                (['-plugin-opt=-basic-block-sections=labels',
                  '-plugin-opt=--basic-block-sections', '-plugin-opt=none'], False),
                (['--lto-basic-block-address-map', '--lto-basic-block-sections=none'], True),
                (['--lto-basic-block-sections=none', '--lto-basic-block-address-map'], True),
                (['--lto-basic-block-address-map', '-plugin-opt=-basic-block-address-map=false'], False),
                (['-plugin-opt=-basic-block-address-map=false', '--lto-basic-block-address-map'], True),
                (['--lto-basic-block-sections=labels', '-plugin-opt=-basic-block-address-map=false'], True),
            ]:
                with self.subTest(major=major, flags=flags):
                    output = self.successful(self.link(obj, flags, llvm / 'lib/LLVMgold.so'))
                    self.assertEqual('.llvm_bb_addr_map' in elf(output)['sections'], mapped)
                    self.assert_map(output) if mapped else self.assert_function(output)

    def test_explicit_map_and_all_sections_respect_the_llvm19_boundary(self):
        for llvm, major in self.toolchains:
            obj = self.object(llvm, 'full')
            for flags in [['--lto-basic-block-address-map', '--lto-basic-block-sections=all'],
                          ['--lto-basic-block-sections=all', '--lto-basic-block-address-map']]:
                with self.subTest(major=major, flags=flags):
                    pair = self.link(obj, flags, llvm / 'lib/LLVMgold.so')
                    if major <= 18:
                        result = self.assert_clean_failure(pair)
                        self.assertIn(b'basic-block sections', result.stderr)
                    else:
                        output = self.successful(pair)
                        records = self.assert_map(output)
                        self.assertTrue(any(record['features'] & 8 for record in records))

    def test_actual_loaded_version_wins_over_misleading_plugin_path(self):
        for llvm, major in self.toolchains:
            directory = self.root / f'llvm-{23 if major <= 19 else 18}' / llvm.name / 'lib'
            directory.mkdir(parents=True)
            plugin = directory / 'LLVMgold.so'
            plugin.symlink_to(llvm / 'lib/LLVMgold.so')
            for flag in ['--lto-basic-block-sections=labels', '--lto-basic-block-address-map']:
                output = self.successful(self.link(self.object(llvm, 'full'), [flag], plugin))
                self.assert_map(output)

    def test_unknown_custom_plugin_is_refused_before_onload(self):
        source = self.root / 'plugin.c'
        obj = self.object(ARGS.old_llvm, 'full')
        for unversioned_llvm in [False, True]:
            source.write_text('int onload(void *tv){__builtin_trap();}\n' +
                              ('void *LLVMGetGlobalContext(void){return 0;}\n'
                               if unversioned_llvm else ''))
            plugin = self.root / f'unknown-{unversioned_llvm}.so'
            self.checked(['cc', '-shared', '-fPIC', source, '-o', plugin])
            for flag in ['--lto-basic-block-sections=labels', '--lto-basic-block-address-map']:
                result = self.assert_clean_failure(self.link(obj, [flag], plugin))
                self.assertIn(b'cannot safely', result.stderr)
                self.assertIn(b'gold plugin', result.stderr)

    def test_native_links_accept_both_options_without_a_plugin(self):
        obj = self.root / 'native.o'
        self.checked([self.compilers[ARGS.old_llvm], '-O2', '-c', self.source, '-o', obj])
        for flag in ['--lto-basic-block-sections=labels', '--lto-basic-block-address-map']:
            for reference in [True, False]:
                output = self.successful(self.link(obj, [flag], reference=reference, discover=True))
                self.assertNotIn('.llvm_bb_addr_map', elf(output)['sections'])
                self.assert_function(output)

    def test_gc_keeps_only_live_function_maps(self):
        source = self.root / 'gc.c'
        source.write_text('''static __attribute__((used,noinline)) int dead(int x) {
 volatile int y=x; return y+123;
}
int f(int x) { volatile int y=x; return y+7; }
''')
        for llvm, major in self.toolchains:
            for mode in ['full', 'thin']:
                obj = self.object(llvm, mode, source)
                for reference in [True, False]:
                    flags = ['--gc-sections', '-e', 'f', '--lto-basic-block-address-map']
                    output = self.successful(self.link(
                        obj, flags, None if reference else llvm / 'lib/LLVMgold.so',
                        reference=reference, shared=False))
                    records = validate(output, ['f'])
                    self.assertEqual(len(records), 1, (major, mode, reference, records))

    def test_relocatable_maps_relink_with_real_function_addresses(self):
        for llvm, major in self.toolchains:
            for mode in ['full', 'thin']:
                obj = self.object(llvm, mode)
                partial = self.successful(self.link(
                    obj, ['-r', '--lto-basic-block-address-map'], llvm / 'lib/LLVMgold.so', shared=False))
                retained = self.root / 'partial.o'
                partial.rename(retained)
                sections = elf(retained)['sections']
                self.assertIn('.llvm_bb_addr_map', sections)
                self.assertIn('.rela.llvm_bb_addr_map', sections)
                # ET_REL map addresses still use relocations. A second ordinary
                # native link must resolve these to the actual function symbols.
                output = self.successful(self.link(retained, []))
                self.assert_map(output)


if __name__ == '__main__':
    unittest.main()
