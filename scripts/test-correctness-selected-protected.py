#!/usr/bin/env python3
"""GNU protected-function address words and target-specific executable policy."""
from pathlib import Path
import sys
import re
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Protected(Audit):
    def compile(self, cc, name, code, flags):
        source = self.root / (name + '.c')
        source.write_text(code)
        obj = source.with_suffix('.o')
        self.checked([cc, '-O1', *flags, '-c', source, '-o', obj])
        return obj

    def test_F1404_symbolic_protected_function_words_keep_calls_local(self):
        for prefix in ['', 'aarch64-', 'arm-', 'riscv64-', 's390x-', 'sparc64-', 'powerpc-', 'm68k-', 'sh4-']:
            prefix = ('arm-linux-gnueabihf-' if prefix == 'arm-' else prefix + 'linux-gnu-' if prefix else '')
            cc = prefix + 'gcc' + ('-13' if prefix == 'arm-linux-gnueabihf-' else '')
            ld = prefix + 'ld'
            obj = self.compile(cc, 'library', '__attribute__((visibility("protected"),noinline)) int pf(void){return 7;}\n'
                               '__attribute__((visibility("protected"))) int pv=9;\n'
                               'void *tab[]={pf,&pv};int callpf(void){return pf();}\n', ['-fPIC'])
            for mode in [[], ['-Bsymbolic'], ['-Bsymbolic-functions']]:
                # GNU SH has a separate symbolic-functions rule; preserve the
                # existing policy while testing default and full-symbolic binding.
                if prefix == 'sh4-linux-gnu-' and mode == ['-Bsymbolic-functions']:
                    continue
                for flavor in ['bald', 'ld.lld']:
                    # GNU and LLD differ for protected function address words.
                    if flavor == 'ld.lld' and prefix in ['m68k-linux-gnu-', 'sh4-linux-gnu-', 'sparc64-linux-gnu-']:
                        continue
                    for reference in [True, False]:
                        if reference and flavor == 'bald':
                            path = self.root / 'gnu.so'
                            result = self.tool([ld, '-shared', *mode, obj, '-o', path])
                        else:
                            result, path = self.link(flavor, [obj], ['-shared', *mode], reference=reference)
                        self.assertEqual(result.returncode, 0, (cc, mode, flavor, result.stderr))
                        report = self.checked(['readelf', '-rW', path])
                        self.assertEqual(bool(re.search(rb'\bpf(?:\s|$)', report)), flavor == 'bald' and not mode,
                                         (cc, flavor, mode, reference, report))
                        if not reference or flavor == 'ld.lld':
                            self.assertIsNone(re.search(rb'\bpv(?:\s|$)', report))
                        self.assertNotIn(b'JUMP_SLOT', report)
                        self.assertEqual(Elf(path).symbols(dynamic=True)['pf'][5] & 3, 3)
                    self.compare(flavor, [obj], ['-shared', *mode])

    def test_F1405_copy_and_canonical_addresses_run_on_new_targets(self):
        library_code = '__attribute__((visibility("protected"))) int pv[4]={7};int *lib_pv(void){return pv;}\n__attribute__((visibility("protected"))) int pf(void){return 7;}void *tab[]={pf};\n'
        directory = self.root / 'driver'
        directory.mkdir()
        (directory / 'ld').symlink_to(self.binary)
        for target in ['s390x', 'sparc64', 'powerpc']:
            cc = target + '-linux-gnu-gcc'
            machine_flags = ['-m64'] if target == 'sparc64' else ['-msecure-plt'] if target == 'powerpc' else []
            libobj = self.compile(cc, 'library', library_code, [*machine_flags, '-fPIC'])
            library = self.root / 'libprotected.so'
            for library_reference in [True, False]:
                driver = [] if library_reference else ['-B' + str(directory) + '/', '-Wl,--no-fork,--threads=1']
                self.checked([cc, *machine_flags, '-shared', *driver, libobj, '-o', library])
                for case in ['copy', 'function', 'address']:
                    code = '#include <stdio.h>\n' + (
                        'extern int pv[];int *lib_pv(void);int main(void){pv[0]=9;printf("%d %d\\n",pv[0],lib_pv()[0]);}' if case == 'copy' else
                        'int pf(void);extern void *tab[];int main(void){printf("%d %d\\n",(void*)pf==tab[0],pf());}' if case == 'function' else
                        'int *exe_pv(void);int *lib_pv(void);int main(void){printf("%d %d\\n",exe_pv()==lib_pv(),exe_pv()[0]);}')
                    compilers = ['gcc', 'clang'] if target == 'powerpc' else ['gcc']
                    for compiler in compilers:
                        obj = self.compile(cc, 'main', code, [*machine_flags, '-fno-pic', '-fno-pie'])
                        helper = self.compile(cc, 'helper', 'extern int pv[];int *exe_pv(void){return pv;}',
                                              [*machine_flags, '-fno-pic', '-fno-pie'])
                        if compiler == 'clang':
                            for name in ['main', 'helper']:
                                self.checked(['clang', '--target=powerpc-linux-gnu', '-isystem', '/usr/powerpc-linux-gnu/include',
                                              '-O1', '-fno-pic', '-fno-pie', '-c', self.root / (name + '.c'), '-o', self.root / (name + '.o')])
                        expected = None
                        for reference, warm in [(True, False), (False, False), (False, True), (False, True)]:
                            path = self.root / 'program'
                            flags = [] if reference else ['-B' + str(directory) + '/', '-Wl,--no-fork,--threads=1' + (',--incremental,--stats' if warm else '')]
                            result = self.tool([cc, *machine_flags, '-no-pie', *flags, obj, *([helper] if case == 'address' else []), library,
                                                '-Wl,-rpath,' + str(self.root), '-o', path], cache=warm)
                            self.assertEqual(result.returncode, 0, (target, case, compiler, result.stderr))
                            run = self.tool(['qemu-' + ('ppc' if target == 'powerpc' else target) + '-static',
                                             '-L', '/usr/' + target + '-linux-gnu', path])
                            self.assertEqual(run.returncode, 0, (target, case, compiler, run.stderr))
                            if reference:
                                expected = run.stdout
                            self.assertEqual(run.stdout, expected, (target, case, compiler, reference, library_reference))
                            report = self.checked(['readelf', '-rW', path])
                            if target != 'powerpc':
                                self.assertEqual(any(b'COPY' in row and re.search(rb'\bpv(?:\s|$)', row) for row in report.splitlines()), case != 'function', (target, case, reference, report))
                            elif case != 'function':
                                self.assertNotIn(b'COPY', report)
                                self.assertIn(b'GLOB_DAT', report)
                            if case == 'function':
                                self.assertEqual(run.stdout, b'1 7\n')

    def test_F1405_ppc_protected_readonly_word_stays_symbolic(self):
        library_obj = self.compile('powerpc-linux-gnu-gcc', 'library', '__attribute__((visibility("protected"))) int pv=7;', ['-fPIC'])
        library = self.root / 'libprotected.so'
        self.checked(['powerpc-linux-gnu-ld', '-shared', library_obj, '-o', library])
        obj = self.obj('word', '.text\n.globl _start\n_start:nop\n.section .rodata\n.long pv\n', 'powerpc-linux-gnu')
        for reference in [True, False]:
            if reference:
                path = self.root / 'gnu'
                result = self.tool(['powerpc-linux-gnu-ld', obj, library, '-o', path])
            else:
                result, path = self.link('bald', [obj, library])
            self.assertEqual(result.returncode, 0, result.stderr)
            report = self.checked(['readelf', '-rW', path])
            self.assertIn(b'R_PPC_ADDR32', report)
            self.assertNotIn(b'COPY', report)


if __name__ == '__main__':
    unittest.main()
