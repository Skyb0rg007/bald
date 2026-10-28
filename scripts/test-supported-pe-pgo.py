#!/usr/bin/env python3
"""PE LTO sample/CS profiles: actual optimizer effects, runtime, cache and reproducer."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--clang', default='clang-18')
parser.add_argument('--profdata', default='llvm-profdata-18')
parser.add_argument('--reader', required=True, help='Clang matching the reference LLD or newer')
parser.add_argument('--library', type=Path, default=Path('/usr/lib/llvm-18/lib/libLTO.so'))
parser.add_argument('--wine', default='/usr/lib/wine/wine64')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


class PePgo(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-pe-pgo-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.linker = self.root / 'lld-link'
        self.linker.symlink_to(ARGS.bald.resolve())
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='', WINEDEBUG='-all')
        self.source = self.root / 'pgo.c'
        self.source.write_text('__declspec(dllexport) __attribute__((noinline))\n'
                               'int choose(int x) {\n  if(x>0) return x*3;\n  return x-7;\n}\n'
                               'int mainCRTStartup(void) {return choose(7);}\n')
        self.seed = self.root / 'seed.prof'
        self.seed.write_text('choose:1:0\n 1: 1\n')
        self.profile = self.root / 'samples.prof'
        self.sample(10)

    def run_tool(self, command, cwd=None):
        result = subprocess.run(list(map(str, command)), cwd=cwd or self.root, env=self.env,
                                capture_output=True, timeout=90)
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def checked(self, command, cwd=None):
        result = self.run_tool(command, cwd)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result

    def sample(self, head):
        self.profile.write_text(f'choose:10000:{head}\n 1: 9999\n 2: 1\n'
                                'mainCRTStartup:1:0\n 1: 1 choose:1\n')

    def obj(self, mode, sampled=False):
        output = self.root / (mode + ('-sampled' if sampled else '') + '.obj')
        self.checked([ARGS.clang, '-target', 'x86_64-pc-windows-msvc', '-O1',
                      '-gline-tables-only', '-fdebug-info-for-profiling', f'-flto={mode}',
                      *(['-fprofile-sample-use=' + str(self.seed)] if sampled else []),
                      '-c', self.source, '-o', output])
        return output

    def link(self, obj, flags=(), reference=False, emit=True, name='result'):
        output = self.root / (name + ('.bc' if emit else '.exe'))
        command = [reference_lld('lld-link') if reference else self.linker,
                   '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib',
                   '/out:' + str(output), *(['/lldemit:llvm'] if emit else []), *flags, obj]
        if not reference:
            command += ['--lto-library=' + str(ARGS.library)]
        self.checked(command)
        return output

    def ir(self, obj, flags=(), reference=False, name='result'):
        output = self.link(obj, flags, reference, name=name)
        text = output.with_suffix('.ll')
        self.checked([ARGS.reader, '-target', 'x86_64-pc-windows-msvc', '-S', '-emit-llvm',
                      '-Xclang', '-disable-llvm-passes', '-x', 'ir', output, '-o', text])
        return text.read_text()

    def count(self, text, function='choose'):
        definition = next(line for line in text.splitlines() if line.startswith('define ') and
                          '@' + function + '(' in line)
        tag = re.search(r'!prof !(\d+)', definition)
        self.assertIsNotNone(tag, definition)
        match = re.search(r'^!' + tag.group(1) + r' = !\{!"function_entry_count", i64 (-?\d+)',
                          text, re.M)
        self.assertIsNotNone(match, definition)
        return int(match.group(1))

    def test_sample_profiles_change_optimizer_metadata_full_and_thin(self):
        for mode in ['full', 'thin']:
            obj = self.obj(mode, True)
            for head in [10, 90]:
                self.sample(head)
                flags = ['/lto-sample-profile:' + str(self.profile)]
                own = self.ir(obj, flags)
                reference = self.ir(obj, flags, True, name='reference')
                self.assertEqual(self.count(own), head + 1)
                self.assertEqual(self.count(own), self.count(reference))
                self.assertNotIn('__profc_choose', own)

    def test_cs_generation_instruments_real_code_and_accepts_output_filename(self):
        for mode in ['full', 'thin']:
            obj = self.obj(mode)
            flags = ['/lto-cs-profile-generate',
                     '/lto-cs-profile-file:' + str(self.root / 'not-created.profraw')]
            own = self.ir(obj, flags)
            reference = self.ir(obj, flags, True, name='reference')
            for text in [own, reference]:
                self.assertIn('@__profc_choose', text)
                self.assertIn('@__profd_choose', text)
                self.assertIn('section ".lprfc$M"', text)
            self.assertFalse((self.root / 'not-created.profraw').exists())
        runtime = self.root / 'runtime.c'
        runtime.write_text('int __llvm_profile_runtime;\n')
        native = runtime.with_suffix('.obj')
        self.checked([ARGS.clang, '-target', 'x86_64-pc-windows-msvc', '-c', runtime, '-o', native])
        output = self.root / 'instrumented.exe'
        self.checked([self.linker, '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib',
                      '/lto-cs-profile-generate', '/out:' + str(output), obj, native,
                      '--lto-library=' + str(ARGS.library)])
        result = self.run_tool([ARGS.wine, output])
        self.assertEqual(result.returncode, 21, result.stderr.decode(errors='replace'))

    def test_indexed_cs_profiles_are_consumed_full_and_thin(self):
        for mode in ['full', 'thin']:
            obj = self.obj(mode)
            generated = self.ir(obj, ['/lto-cs-profile-generate'])
            record = next(line for line in generated.splitlines() if line.startswith('@__profd_choose '))
            function_hash = re.search(r'\} \{ i64 \d+, i64 (\d+),', record).group(1)
            counters = int(re.search(r'@__profc_choose = .*?\[(\d+) x i64\]', generated).group(1))
            profile = self.root / 'cs.proftext'
            profile.write_text(':ir\n:csir\nchoose\n' + function_hash + '\n' + str(counters) +
                               '\n' + '\n'.join(['1000', *(['999'] * (counters - 1))]) + '\n')
            indexed = self.root / 'cs.profdata'
            self.checked([ARGS.profdata, 'merge', profile, '-o', indexed])
            flags = ['/lto-cs-profile-file:' + str(indexed)]
            own = self.ir(obj, flags)
            reference = self.ir(obj, flags, True, name='reference')
            self.assertEqual(self.count(own), 1000)
            self.assertEqual(self.count(own), self.count(reference))
            self.assertIn('!"branch_weights"', own)
            self.assertNotIn('@__profc_choose', own)

    def test_content_changes_invalidate_the_profile_codegen_namespace(self):
        obj = self.obj('thin', True)
        cache = self.root / 'cache'
        flags = ['/lto-sample-profile:' + str(self.profile), '/lldltocache:' + str(cache)]
        image = self.link(obj, flags, emit=False)
        first = {str(path): path.stat().st_mtime_ns for path in cache.rglob('llvmcache-*')}
        self.assertTrue(first)
        self.link(obj, flags, emit=False)
        self.assertEqual(first, {str(path): path.stat().st_mtime_ns for path in cache.rglob('llvmcache-*')})
        self.sample(90)
        self.link(obj, flags, emit=False)
        later = {str(path): path.stat().st_mtime_ns for path in cache.rglob('llvmcache-*')}
        self.assertTrue(set(later) - set(first), (first, later))
        self.assertTrue(all(later[path] == timestamp for path, timestamp in first.items()))
        result = self.run_tool([ARGS.wine, image])
        self.assertEqual(result.returncode, 21, result.stderr.decode(errors='replace'))

    def test_profiles_are_captured_and_replayed_from_the_reproducer(self):
        obj = self.obj('full', True)
        archive = self.root / 'capture.tar'
        flags = ['/lto-sample-profile:' + str(self.profile), '/reproduce:' + str(archive)]
        self.link(obj, flags, emit=False)
        extract = self.root / 'extracted'
        with tarfile.open(archive) as tar:
            profiles = [member for member in tar.getmembers() if member.name.endswith('/samples.prof')]
            self.assertEqual(len(profiles), 1)
            self.assertEqual(tar.extractfile(profiles[0]).read(), self.profile.read_bytes())
            tar.extractall(extract, filter='data')
        response = next(extract.rglob('response.txt'))
        self.assertNotIn('/lto-sample-profile:' + str(self.profile), response.read_text())
        obj.unlink()
        self.profile.unlink()
        self.checked([self.linker, '@' + response.name], response.parent)

    def test_cache_enabled_links_require_profile_inputs(self):
        obj = self.obj('thin', True)
        self.env['BALD_CACHE'] = str(self.root / 'input-cache')
        flags = ['/lto-sample-profile:' + str(self.profile)]
        self.link(obj, flags, emit=False)
        self.link(obj, flags, emit=False)
        self.profile.unlink()
        result = self.run_tool([self.linker, '/entry:mainCRTStartup', '/subsystem:console',
                               '/nodefaultlib', '/out:' + str(self.root / 'result.exe'), *flags, obj,
                               '--lto-library=' + str(ARGS.library)])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'samples.prof', result.stderr)

    def test_missing_and_malformed_profiles_fail_without_crashing(self):
        obj = self.obj('thin', True)
        for name in ['samples.prof', 'missing.prof']:
            if name == 'samples.prof':
                self.profile.write_text('broken')
            for flag in ['/lto-sample-profile:', '/lto-cs-profile-file:']:
                result = self.run_tool([self.linker, '/entry:mainCRTStartup', '/subsystem:console',
                                       '/nodefaultlib', '/lldemit:llvm', flag + str(self.root / name),
                                       '/out:' + str(self.root / 'bad.bc'), obj,
                                       '--lto-library=' + str(ARGS.library)])
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn(b'killed by signal', result.stderr)


if __name__ == '__main__':
    unittest.main()
