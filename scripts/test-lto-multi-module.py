#!/usr/bin/env -S uv run --managed-python --script
"""F108: later LLVM modules participate in direct, archive and partial routes."""
import ast
import os
import re
import struct
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
REF = reference_lld('ld.lld')


@unittest.skipUnless(sys.platform == 'linux' and os.uname().machine == 'x86_64',
                     'native x86-64 ELF execution required')
class MultipleModules(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-multi-module-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.alias = self.root / 'ld.lld'
        self.alias.symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')
        for name, text in [('first', 'extern int second(void); int first(void){return second()+1;}'),
                           ('second', '__attribute__((noinline,used)) int second(void){return 41;}'),
                           ('unused', 'int third(void){return 13;}')]:
            (self.root / (name + '.c')).write_text(text)
            self.tool(['clang', '-flto', '-O1', '-c', name + '.c', '-o', name + '.bc'])
        (self.root / 'start.s').write_text('.text\n.globl _start\n_start: call first\n'
            'mov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        self.tool(['as', 'start.s', '-o', 'start.o'])

    def tool(self, command, ok=True):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode == 0, ok, f'{command}: {result.stderr}')
        self.assertNotIn('panicked', result.stderr)
        return result

    def link(self, linker, inputs, flags=(), output='out'):
        own = ['--no-fork', '--threads=1', '-m', 'elf_x86_64'] if linker in [BINARY, self.alias] else []
        self.last_link_stderr = self.tool([linker, *own, *flags, *inputs, '-o', output]).stderr
        return self.root / output

    def test_later_definitions_are_not_hidden_by_the_first_summary(self):
        for count in [2, 3]:
            self.tool(['llvm-cat', '-b', 'first.bc', 'second.bc', *(['unused.bc'] if count == 3 else []),
                       '-o', 'all.bc'])
            raw = (self.root / 'all.bc').read_bytes()
            for wrapped in [False, True]:
                payload = raw if not wrapped else struct.pack('<5I', 0x0b17c0de, 0, 20,
                    len(raw), 0x01000007) + raw
                (self.root / 'all.bc').write_bytes(payload)
                (self.root / 'all.a').unlink(missing_ok=True)
                self.tool(['llvm-ar', 'rcs', 'all.a', 'all.bc'])
                names = self.tool(['llvm-nm', 'all.bc']).stdout
                self.assertIn('first', names)
                self.assertIn('second', names)
                for inputs in [['all.bc'], ['all.a']]:
                    for partial in [None, BINARY, REF]:
                        with self.subTest(count=count, archive=inputs[0].endswith('.a'), partial=str(partial)):
                            selected = ['start.o', *inputs]
                            if partial is not None:
                                self.link(partial, selected, ['-r'], 'partial.o')
                                selected = ['partial.o']
                            for final in [BINARY, REF]:
                                out = self.link(final, selected, ['-static'])
                                result = subprocess.run([out], timeout=10)
                                self.assertEqual(result.returncode, 42)
                                table = self.tool(['llvm-nm', out]).stdout
                                self.assertIn('first', table)
                                self.assertIn('second', table)

    def test_later_dependency_requests_replay_original_ir_and_selected_members(self):
        # The new library calls an otherwise unused IR definition. Merely
        # appending that library after codegen loses this definition.
        sources = {
            'first': 'extern int second(void); int first(void){return second()+1;} '
                     '__attribute__((noinline)) int preserved(void){return 34;} '
                     'int unneeded_by_dependency(void){return 99;} '
                     '__attribute__((weak,noinline)) int choice(void){return 7;} int shared_common;',
            'second': '#pragma comment(lib, "extra")\n'
                      'extern int dep(void); int second(void){return dep()+1;}',
            'extra': 'extern int preserved(void), shared_common; int choice(void){return 6;} '
                     'int dep(void){return preserved()+choice()+shared_common;}',
            'unselected': '#pragma comment(lib, "missing_dependency_must_stay_lazy")\n'
                          'int never_called(void){return 19;}',
        }
        for name, text in sources.items():
            (self.root / (name + '.c')).write_text(text)
            self.tool(['clang', '-flto', '-fcommon', '-O1', '-c', name + '.c', '-o', name + '.bc'])
        self.tool(['clang', '-O1', '-c', 'extra.c', '-o', 'extra.o'])
        self.tool(['llvm-cat', '-b', 'first.bc', 'second.bc', '-o', 'all.bc'])
        # llvm-cat removes the fast summary even for one module.
        self.tool(['llvm-cat', '-b', 'unselected.bc', '-o', 'unselected-container.bc'])
        self.tool(['llvm-ar', 'rcs', 'all.a', 'all.bc', 'unselected-container.bc', 'unselected.bc'])
        (self.root / 'tail.c').write_text('#pragma comment(lib, "extra")\n'
            'extern int preserved(void), shared_common; '
            'extern int choice(void); int tail(void){return preserved()+choice()+shared_common;}')
        self.tool(['clang', '-O1', '-c', 'tail.c', '-o', 'tail.o'])
        self.tool(['llvm-ar', 'rcs', 'libtail.a', 'tail.o'])
        for provider in ['extra.o', 'extra.bc']:
            if provider == 'extra.bc':
                (self.root / 'extra.c').write_text('#pragma comment(lib, "tail")\n'
                    'extern int tail(void); int choice(void){return 6;} int dep(void){return tail();}')
                self.tool(['clang', '-flto', '-O1', '-c', 'extra.c', '-o', 'extra.bc'])
            archive = self.root / 'libextra.a'
            archive.unlink(missing_ok=True)
            self.tool(['llvm-ar', 'rcs', 'libextra.a', provider])
            for inputs in [['first.bc', 'second.bc'], ['all.bc'], ['all.a']]:
                for linker in [BINARY, self.alias, REF]:
                    with self.subTest(provider=provider, inputs=inputs, linker=str(linker)):
                        out = self.link(linker, ['start.o', *inputs], ['-static', '-L.'])
                        self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)
                        own = ['--no-fork', '--threads=1'] if linker in [BINARY, self.alias] else []
                        failed = self.tool([linker, *own, '-static', '-L.',
                            '--no-dependent-libraries', 'start.o', *inputs, '-o', 'disabled'], ok=False)
                        self.assertIn('dep', failed.stderr)
            trace_counts = None
            for inputs in [['first.bc', 'second.bc'], ['all.bc'], ['all.a']]:
                out = self.link(BINARY, ['start.o', *inputs],
                    ['-static', '-L.', '-y', 'first', '-y', 'preserved'])
                counts = {name: sum(line.endswith('definition of ' + name)
                    for line in self.last_link_stderr.splitlines()) for name in ['first', 'preserved']}
                if trace_counts is None:
                    self.assertTrue(all(counts.values()), self.last_link_stderr)
                    trace_counts = counts
                else:
                    self.assertEqual(counts, trace_counts, self.last_link_stderr)
                self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)
            for producer in [BINARY, REF]:
                self.link(producer, ['start.o', 'all.bc'], ['-r', '-L.'], 'partial.o')
                for consumer in [BINARY, REF]:
                    out = self.link(consumer, ['partial.o'], ['-static', '-L.'])
                    self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)

        dso = self.root / 'dso'
        dso.mkdir()
        (self.root / 'tail-dso.c').write_text('extern int preserved(void); int tail(void){return preserved()+6;}')
        (self.root / 'extra-dso.c').write_text('extern int tail(void); int dep(void){return tail();}')
        self.tool(['clang', '-shared', '-fPIC', '-nostdlib', 'tail-dso.c',
                   '-Wl,-soname,libtail.so', '-o', 'dso/libtail.so'])
        self.tool(['clang', '-shared', '-fPIC', '-nostdlib', 'extra-dso.c', '-Ldso',
                   '-Wl,--no-as-needed', '-ltail', '-Wl,-rpath,$ORIGIN',
                   '-Wl,-soname,libextra.so', '-o', 'dso/libextra.so'])
        for inputs in [['first.bc', 'second.bc'], ['all.bc'], ['all.a']]:
            for linker in [BINARY, self.alias, REF]:
                with self.subTest(dynamic_inputs=inputs, linker=str(linker)):
                    # GNU's LLVMgold plugin and LLD can omit an unannotated
                    # callback used only by an indirect DSO. Export it explicitly
                    # so this case checks dependency replay and execution.
                    export = ['--export-dynamic-symbol=preserved']
                    out = self.link(linker, ['start.o', *inputs], ['-pie', '-L' + str(dso), '-L.',
                        '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', str(dso),
                        '-rpath-link', str(dso), *export])
                    symbols = self.tool(['llvm-nm', '-D', out]).stdout
                    self.assertIn('preserved', symbols)
                    self.assertNotIn('unneeded_by_dependency', symbols)
                    self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)
        # Linking succeeds without an explicit export, as with GNU LLVMgold
        # and LLD, but codegen has dropped the callback the loader still needs.
        for linker in [BINARY, self.alias, REF]:
            with self.subTest(implicit_callback=str(linker)):
                image = self.link(linker, ['start.o', 'all.bc'], ['-pie', '-L' + str(dso),
                    '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', str(dso), '-rpath-link', str(dso)])
                self.assertNotIn('preserved', self.tool(['llvm-nm', '-D', image]).stdout)
                split = subprocess.run([image], capture_output=True, text=True, timeout=10)
                self.assertEqual(split.returncode, 127)
                self.assertIn('undefined symbol: preserved', split.stderr)

    def test_corrupt_serialized_tables_reconstruct_valid_ir(self):
        (self.root / 'second.c').write_text('#pragma comment(lib, "extra")\n'
            'extern int dep(void); int second(void){return dep()+1;}')
        (self.root / 'extra.c').write_text('int dep(void){return 40;}')
        self.tool(['clang', '-flto', '-O1', '-c', 'second.c', '-o', 'second.bc'])
        self.tool(['clang', '-O1', '-c', 'extra.c', '-o', 'extra.o'])
        self.tool(['llvm-ar', 'rcs', 'libextra.a', 'extra.o'])
        original = (self.root / 'second.bc').read_bytes()
        dump = self.tool(['llvm-bcanalyzer', '--dump', '--show-binary-blobs', 'second.bc']).stdout
        match = re.search(r"<SYMTAB_BLOCK[^>]*>.*?blob data = ('(?:\\.|[^'\\])*')", dump, re.S)
        self.assertIsNotNone(match)
        table = ast.literal_eval('b' + match[1])
        self.assertGreaterEqual(len(table), 76)
        at = original.index(table)
        self.assertEqual(original.count(table), 1)
        symbol = struct.unpack_from('<I', table, 28)[0]
        dependency = struct.unpack_from('<I', table, 68)[0]
        self.assertGreater(struct.unpack_from('<I', table, 72)[0], 0)
        mutations = [('version', 0, 99), ('modules', 16, 2),
            ('symbols_range', 28, 0xfffffff0), ('symbols_count', 32, 0xffffffff),
            ('symbol_name', symbol, 0xffffffff), ('dependency_count', 72, 0xffffffff),
            ('dependency_name', dependency, 0xffffffff)]
        def ir(path):
            text = '\n'.join(line for line in self.tool(['llvm-dis', path, '-o', '-']).stdout.splitlines()
                             if not line.startswith('; ModuleID ='))
            return re.sub(r'path: "[^"]*"', 'path: "<input>"', text)
        expected_ir = ir('second.bc')
        for label, field, value in mutations:
            data = bytearray(original)
            struct.pack_into('<I', data, at + field, value)
            for wrapped in [False, True]:
                payload = bytes(data)
                if wrapped:
                    payload = struct.pack('<5I', 0x0b17c0de, 0, 20, len(payload), 0x01000007) + payload
                (self.root / 'mutant.bc').write_bytes(payload)
                with self.subTest(mutation=label, wrapped=wrapped):
                    # LLVM's IR decoder ignores serialized linker tables. Prove
                    # these fixtures retain the original program and metadata.
                    self.assertEqual(ir('mutant.bc'), expected_ir)
                    self.tool(['llvm-dis', 'mutant.bc', '-o', 'canonical.ll'])
                    self.tool(['llvm-as', 'canonical.ll', '-o', 'canonical.bc'])
                    reference = self.link(REF, ['start.o', 'first.bc', 'canonical.bc'], ['-static', '-L.'])
                    self.assertEqual(subprocess.run([reference], timeout=10).returncode, 42)
                    valid = original
                    if wrapped:
                        valid = struct.pack('<5I', 0x0b17c0de, 0, 20, len(valid), 0x01000007) + valid
                    (self.root / 'valid.bc').write_bytes(valid)
                    self.tool(['llvm-ar', 'rcs', 'valid.a', 'valid.bc'])
                    archive = (self.root / 'valid.a').read_bytes()
                    self.assertEqual(archive.count(valid), 1)
                    # Keep a valid independently generated archive index. Do
                    # not ask the reference archiver to interpret corrupt tables.
                    (self.root / 'mutant.a').write_bytes(archive.replace(valid, payload))
                    for input_name in ['mutant.bc', 'mutant.a']:
                        for workers, cache in [(1, '0'), (4, '0'), (1, 'cache'), (1, 'cache')]:
                            self.env['BALD_CACHE'] = cache
                            out = self.link(BINARY, ['start.o', 'first.bc', input_name],
                                            ['-static', '-L.', '--verbose', f'--threads={workers}'])
                            self.assertIn('reconstructing LLVM symbol summary', self.last_link_stderr)
                            self.assertIn('replaying LTO after reconstructed dependency metadata', self.last_link_stderr)
                            self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)
                    (self.root / 'mutant.bc').write_bytes(valid)
                    self.env['BALD_CACHE'] = 'cache'
                    out = self.link(BINARY, ['start.o', 'first.bc', 'mutant.bc'],
                                    ['-static', '-L.', '--verbose'])
                    self.assertNotIn('reconstructing LLVM symbol summary', self.last_link_stderr)
                    self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)
        self.env['BALD_CACHE'] = '0'

    def test_metadata_only_requests_obey_eager_lazy_and_whole_archive_scope(self):
        (self.root / 'meta.c').write_text('#pragma comment(lib, "required_missing_dependency")\n')
        self.tool(['clang', '-flto', '-c', 'meta.c', '-o', 'meta.bc'])
        self.tool(['llvm-cat', '-b', 'meta.bc', '-o', 'opaque-meta.bc'])
        self.tool(['llvm-ar', 'rcs', 'meta.a', 'opaque-meta.bc'])
        (self.root / 'native.s').write_text('.text\n.globl first\nfirst: mov $42,%eax; ret\n'
            '.section .note.GNU-stack,"",@progbits\n')
        self.tool(['as', 'native.s', '-o', 'native.o'])
        for linker in [BINARY, self.alias, REF]:
            own = ['--no-fork', '--threads=1'] if linker in [BINARY, self.alias] else []
            for inputs in [['meta.bc'], ['opaque-meta.bc'], ['--whole-archive', 'meta.a']]:
                failure = self.tool([linker, *own, '-static', 'start.o', 'native.o',
                                     *inputs, '-o', 'bad'], ok=False)
                self.assertIn('required_missing_dependency', failure.stderr)
            out = self.link(linker, ['start.o', 'native.o', 'meta.a'], ['-static'])
            self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)

    def test_explicit_and_pattern_roots_select_reconstructed_archive_symbols(self):
        self.tool(['llvm-cat', '-b', 'unused.bc', '-o', 'opaque-third.bc'])
        self.tool(['llvm-ar', 'rcs', 'third.a', 'opaque-third.bc'])
        (self.root / 'native.s').write_text('.text\n.globl first\nfirst: mov $42,%eax; ret\n'
            '.section .note.GNU-stack,"",@progbits\n')
        self.tool(['as', 'native.s', '-o', 'native.o'])
        for linker in [BINARY, self.alias, REF]:
            for flags in [['-u', 'third'], ['--undefined-glob=th*']]:
                out = self.link(linker, ['start.o', 'native.o', 'third.a'], ['-static', *flags])
                self.assertIn('third', self.tool(['llvm-nm', out]).stdout,
                              f'{linker}: {flags}: reconstructed definition disappeared')
                self.assertEqual(subprocess.run([out], timeout=10).returncode, 42)

    def test_opaque_thin_indexes_schedule_only_selected_modules(self):
        (self.root / 'old').mkdir()
        for name, source in [('root', 'int used(void); int result(void){return used();}'),
                             ('used', 'int used(void){return 42;}'),
                             ('unused', 'int unused(void){return 19;}')]:
            (self.root / 'thin.c').write_text(source)
            self.tool(['clang', '-flto=thin', '-O2', '-c', 'thin.c', '-o', 'thin.bc'])
            self.tool(['llvm-cat', '-b', 'thin.bc', '-o', 'old/' + name + '.bc'])
        self.tool(['llvm-ar', 'rcs', 'old/libthin.a', 'old/used.bc', 'old/unused.bc'])
        schedules = []
        for linker in [REF, BINARY, self.alias]:
            observed = []
            for include_unused in [False, True, False]:
                flags = ['-shared', '-u', 'result', '--thinlto-index-only=jobs',
                    '--thinlto-prefix-replace=old;indexes;native', '--thinlto-emit-imports-files']
                if include_unused: flags += ['-u', 'unused']
                self.link(linker, ['old/root.bc', 'old/libthin.a'], flags)
                jobs = (self.root / 'jobs').read_text().splitlines()
                normalized = [re.sub(r' at \d+\)', ')', name) for name in jobs]
                self.assertEqual(len(jobs), 3 if include_unused else 2)
                self.assertEqual(len(set(normalized)), len(jobs))
                self.assertEqual(any('unused.bc' in name for name in jobs), include_unused)
                self.assertTrue(any('root.bc' in name for name in jobs))
                for name in jobs:
                    path = name.replace('native/', 'indexes/')
                    self.assertIn('GLOBALVAL_SUMMARY_BLOCK', self.tool(
                        ['llvm-bcanalyzer', '-dump', path + '.thinlto.bc']).stdout)
                    self.assertTrue((self.root / (path + '.imports')).exists())
                observed.append(normalized)
            schedules.append(observed)
        self.assertEqual(schedules[0], schedules[1])
        self.assertEqual(schedules[0], schedules[2])

    def test_duplicate_in_a_later_module_is_diagnosed(self):
        self.tool(['llvm-cat', '-b', 'first.bc', 'second.bc', 'second.bc', '-o', 'duplicate.bc'])
        result = self.tool([BINARY, '--no-fork', '-m', 'elf_x86_64', '-r',
                            'duplicate.bc', '-o', 'bad.o'], ok=False)
        self.assertTrue(any(word in result.stderr.lower() for word in ['duplicate', 'multiply defined']),
                        result.stderr)
        # Pinned LLD coalesces identical modules within one llvm-cat container.
        # Both frontends must still reject independent conflicting input files.
        self.tool([REF, '-r', 'duplicate.bc', '-o', 'reference-duplicate.o'])
        (self.root / 'conflict.c').write_text('int second(void){return 99;}')
        self.tool(['clang', '-flto', '-O1', '-c', 'conflict.c', '-o', 'conflict.bc'])
        for linker in [BINARY, self.alias, REF]:
            own = ['--no-fork', '-m', 'elf_x86_64'] if linker in [BINARY, self.alias] else []
            result = self.tool([linker, *own, '-r', '-y', 'second', 'second.bc', 'conflict.bc', '-o', 'bad.o'], ok=False)
            if linker == BINARY:
                self.assertEqual(sum(line.endswith('definition of second')
                    for line in result.stderr.splitlines()), 2, result.stderr)
            self.assertTrue(any(word in result.stderr.lower() for word in ['duplicate', 'multiply defined']),
                            result.stderr)


if __name__ == '__main__':
    unittest.main()
