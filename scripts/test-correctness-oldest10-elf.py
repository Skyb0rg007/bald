#!/usr/bin/env python3
"""GNU archive/COMMON/as-needed/group chronology regressions F1307--F1310."""
from pathlib import Path
import json
import os
import re
import shutil
import sys
import tempfile
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class OldestArchives(Audit):
    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)
        self.refs = self.root / 'refs'
        self.refs.mkdir()
        (self.refs / 'ld').symlink_to(shutil.which('ld'))
        (self.refs / 'ld.lld').symlink_to(reference_lld('ld.lld'))

    def tearDown(self):
        destination = os.environ.get('BALD_OLDEST10_ELF_FIXTURES')
        if destination:
            shutil.copytree(self.root, Path(destination) / self._testMethodName, symlinks=True)
        super().tearDown()

    def tool(self, args, cache=False):
        result = super().tool(args, cache=cache)
        if os.environ.get('BALD_OLDEST10_ELF_FIXTURES'):
            with (self.root / 'commands.jsonl').open('a') as stream:
                stream.write(json.dumps({'command': list(map(str, args)), 'cache': cache,
                    'status': result.returncode, 'stdout_hex': result.stdout.hex(),
                    'stderr': result.stderr.decode(errors='replace')}) + '\n')
        return result

    def cc(self, name, source):
        path = self.root / (name + '.c')
        path.write_text(source)
        output = path.with_suffix('.o')
        self.checked(['gcc', '-O1', '-fPIC', '-fcommon', '-c', path, '-o', output])
        return output

    def library(self, name, source):
        obj = self.cc(name, source)
        output = self.root / ('lib' + name + '.so')
        self.checked(['ld', '-shared', '-soname', output.name, obj, '-o', output])
        return output

    def archive(self, name, objects):
        output = self.root / (name + '.a')
        self.checked(['ar', 'rcs', output, *objects])
        return output

    def exe(self, flavor, objects, flags, reference=False, warm=False):
        directory = self.refs if reference else self.root
        command = ['gcc', '-B' + str(directory) + '/',
                   *(['-fuse-ld=lld'] if flavor == 'ld.lld' else []),
                   '-no-pie', '-Wl,-rpath,' + str(self.root), *flags, *objects,
                   '-o', self.root / 'out']
        if not reference:
            command += ['-Wl,--no-fork,--threads=1']
        if warm:
            command += ['-Wl,--incremental,--stats']
        result = self.tool(command, cache=warm)
        self.assertEqual(result.returncode, 0, (flavor, reference, result.stderr.decode(errors='replace')))
        routes = os.environ.get('BALD_COMPLETION_ROUTES')
        if warm and routes:
            with open(routes, 'a') as stream:
                stream.write(json.dumps({'test': self.id(), 'status': result.returncode,
                                         'command': list(map(str, command)),
                                         'stderr': result.stderr.decode(errors='replace')}) + '\n')
        if not reference and not warm:
            self.exe(flavor, objects, flags, warm=True)
            temporary = tempfile.TemporaryDirectory(prefix='exe-', dir=self.root / 'fresh')
            self.addCleanup(temporary.cleanup)
            fresh = Path(temporary.name) / 'out'
            fresh_command = list(command)
            fresh_command[fresh_command.index('-o') + 1] = fresh
            fresh_command += ['-Wl,--incremental,--stats']
            result = self.tool(fresh_command)
            self.assertEqual(result.returncode, 0, result.stderr)
            if routes:
                with open(routes, 'a') as stream:
                    stream.write(json.dumps({'test': self.id(), 'mode': 'fresh', 'status': result.returncode,
                                             'command': list(map(str, fresh_command)),
                                             'stderr': result.stderr.decode(errors='replace')}) + '\n')
            self.assertEqual((self.root / 'out').read_bytes(), fresh.read_bytes())
            self.exe(flavor, objects, flags, warm=True)
            self.assertEqual((self.root / 'out').read_bytes(), fresh.read_bytes())
        return self.root / 'out'

    def runtime_facts(self, path, names):
        result = self.tool([path])
        self.assertEqual(result.returncode, 0, result.stderr)
        image = Elf(path)
        symbols = image.symbols()
        dynamic = self.checked(['readelf', '-dW', path]).decode()
        return {'stdout': result.stdout.decode(),
                'symbols': {name: (symbols[name][2], symbols[name][3], symbols[name][4] != 0, symbols[name][5] & 3)
                            for name in names if name in symbols},
                'needed': sorted(name for name in re.findall(r'\(NEEDED\).*\[(.*?)\]', dynamic)
                                 if name.startswith('libcase'))}

    def compare_runtime(self, flavor, objects, flags, names, expected_gnu=None):
        reference = self.exe(flavor, objects, flags, reference=True)
        expected = self.runtime_facts(reference, names)
        receipt = None
        if os.environ.get('BALD_OLDEST10_ELF_FIXTURES'):
            receipt = self.root / ('case-' + str(len(list(self.root.glob('case-*.json')))))
            shutil.copyfile(reference, receipt.with_suffix('.reference'))
        if expected_gnu is not None and flavor == 'bald':
            self.assertEqual(expected['stdout'], expected_gnu)
        if not REFERENCE_ONLY:
            actual = self.exe(flavor, objects, flags)
            actual_image = actual
            actual = self.runtime_facts(actual, names)
            if receipt is not None:
                shutil.copyfile(actual_image, receipt.with_suffix('.candidate'))
                receipt.with_suffix('.json').write_text(json.dumps({'flavor': flavor,
                    'objects': list(map(str, objects)), 'flags': flags,
                    'reference_facts': expected, 'candidate_facts': actual}, indent=2) + '\n')
            # Established final-executable policy (also definition-completion/F39):
            # GNU retains GLOBAL HIDDEN; Bald localizes it while retaining HIDDEN.
            # Require the exact split and matching type/definedness/visibility.
            if flavor == 'bald':
                for name, symbol in expected['symbols'].items():
                    observed = actual['symbols'].get(name)
                    if symbol[1] == 1 and symbol[3] in (1, 2) and observed is not None:
                        self.assertEqual(observed, (symbol[0], 0, symbol[2], symbol[3]))
                        actual['symbols'][name] = symbol
            self.assertEqual(actual, expected, (flavor, list(map(str, objects)), flags))
        return expected

    def test_f1307_weak_regular_displaces_dso_before_common_upgrade(self):
        library = self.library('case1307', 'int s8=91008;')
        weak = self.cc('weak', '__attribute__((weak)) int s8=3008;')
        common = self.cc('common', 'int s8;')
        strong = self.cc('strong', 'int s8=8008; int archive_marker=1; extern int effect; '
                         '__attribute__((constructor)) static void initialize(void){effect++;}')
        archive = self.archive('provider', [strong])
        main = self.cc('main', '#include <stdio.h>\nextern int s8; int effect; '
                       'int main(void){printf("%d %d\\n",s8,effect);return 0;}')
        for flavor in ['bald', 'ld.lld']:
            for native, expected in [([weak, common], '8008 1\n'), ([common], '91008 0\n')]:
                self.compare_runtime(flavor, [main, library, *native, archive], ['-Wl,--no-as-needed'],
                                     ['s8', 'archive_marker'], expected)

    def test_f1307_opposite_native_orders_preserve_current_binding(self):
        library = self.library('case1307', 'int s8=91008;')
        weak = self.cc('weak', '__attribute__((weak)) int s8=3008;')
        common = self.cc('common', 'int s8;')
        strong = self.cc('strong', 'int s8=8008; int archive_marker=1; extern int effect; '
                         '__attribute__((constructor)) static void initialize(void){effect++;}')
        archive = self.archive('provider', [strong])
        main = self.cc('main', '#include <stdio.h>\nextern int s8; int effect; '
                       'int main(void){printf("%d %d\\n",s8,effect);return 0;}')
        orders = [([library, weak, common], '8008 1\n'),
                  ([library, common, weak], '3008 0\n'),
                  ([common, library, weak], '3008 0\n'),
                  ([weak, library, common], '8008 1\n')]
        for flavor in ['bald', 'ld.lld']:
            for order, expected in orders:
                self.compare_runtime(flavor, [main, *order, archive], ['-Wl,--no-as-needed'],
                                     ['s8', 'archive_marker'], expected)

    def test_f1308_command_line_root_does_not_need_as_needed_library(self):
        library = self.library('case1308', 'int s2=90002; int other=9;')
        strong = self.cc('strong', 'int s2=4002; int archive_marker=1; extern int effect; '
                         '__attribute__((constructor)) static void initialize(void){effect++;}')
        archive = self.archive('provider', [strong])
        weakmain = self.cc('weakmain', '#include <stdio.h>\nextern int s2 __attribute__((weak)); int effect; '
                           'int main(void){printf("%d %d\\n",&s2?s2:-1,effect);return 0;}')
        needmain = self.cc('needmain', '#include <stdio.h>\nextern int s2; int effect; '
                           'int main(void){printf("%d %d\\n",s2,effect);return 0;}')
        for flavor in ['bald', 'ld.lld']:
            self.compare_runtime(flavor, [library, weakmain, archive], ['-Wl,-u,s2,--as-needed'],
                                 ['s2', 'archive_marker'], '4002 1\n')
            self.compare_runtime(flavor, [needmain, library, archive], ['-Wl,-u,s2,--as-needed'],
                                 ['s2', 'archive_marker'], '90002 0\n')

    def test_f1308_raw_root_and_weak_archive_provider(self):
        library = self.library('case1308', 'int s2=90002;')
        entry = self.obj('entry', '.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n')
        for weak in [False, True]:
            member = self.cc('member', ('__attribute__((weak)) ' if weak else '')
                             + 'int s2=4002; int archive_marker=1;')
            archive = self.archive('weak' if weak else 'strong', [member])
            for flavor in ['bald', 'ld.lld']:
                expected = None
                for reference in ([True] if REFERENCE_ONLY else [True, False]):
                    result, path = self.link(flavor, [entry, library, archive], ['-u', 's2', '--as-needed'], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    symbols = Elf(path).symbols()
                    dynamic = self.checked(['readelf', '-dW', path])
                    facts = ('archive_marker' in symbols, b'[libcase1308.so]' in dynamic)
                    if reference:
                        expected = facts
                    else:
                        self.assertEqual(facts, expected, (flavor, weak))
                        self.compare(flavor, [entry, library, archive], ['-u', 's2', '--as-needed'])
                    if flavor == 'bald':
                        self.assertTrue(facts[0])
                        self.assertFalse(facts[1])
                        self.assertNotEqual(symbols['s2'][4], 0)
                        self.assertEqual(symbols['s2'][3], 2 if weak else 1)

    def test_f1308_other_object_demand_keeps_complete_library(self):
        library = self.library('case1308', 'int s2=90002; int other=9;')
        member = self.cc('member', 'int s2=4002; int archive_marker=1; extern int effect; '
                         '__attribute__((constructor)) static void initialize(void){effect++;}')
        archive = self.archive('provider', [member])
        main = self.cc('main', '#include <stdio.h>\nextern int s2 __attribute__((weak)),other; int effect; '
                       'int main(void){printf("%d %d %d\\n",&s2?s2:-1,other,effect);return 0;}')
        weakmain = self.cc('weakmain', '#include <stdio.h>\nextern int s2 __attribute__((weak)); int effect; '
                           'int main(void){printf("%d %d\\n",&s2?s2:-1,effect);return 0;}')
        for flavor in ['bald', 'ld.lld']:
            self.compare_runtime(flavor, [main, library, archive], ['-Wl,-u,s2,--as-needed'],
                                 ['s2', 'archive_marker'], '90002 9 0\n')
            for order in [[library, weakmain, archive], [weakmain, library, archive]]:
                self.compare_runtime(flavor, order, ['-Wl,-u,s2,--as-needed'],
                                     ['s2', 'archive_marker'], '4002 1\n')
            self.compare_runtime(flavor, [library, weakmain, archive], ['-Wl,-u,s2,--no-as-needed'],
                                 ['s2', 'archive_marker'], '90002 0\n')

    def test_f1309_common_activates_as_needed_library_and_its_references(self):
        common = self.cc('common', 'int s3;')
        library = self.library('case1309', 'int s3=90003; extern int s2; void *r[]={&s2};')
        member = self.cc('member', 'int s2=10002; int archive_marker=1; extern int effect; '
                         '__attribute__((constructor)) static void initialize(void){effect++;}')
        archive = self.archive('provider', [member])
        main = self.cc('main', '#include <stdio.h>\nextern int s3; extern int s2 __attribute__((weak)); int effect; '
                       'int main(void){printf("%d %d %d\\n",s3,&s2?s2:-1,effect);return 0;}')
        for flavor in ['bald', 'ld.lld']:
            for mode in ['--as-needed', '--no-as-needed']:
                self.compare_runtime(flavor, [common, library, '-Wl,--no-as-needed', archive, main],
                                     ['-Wl,' + mode], ['s3', 's2', 'archive_marker'], '90003 10002 1\n')

    def test_f1309_displacing_provider_and_visibility_boundaries(self):
        common = self.cc('common', 'int s3;')
        hidden = self.cc('hidden', '__attribute__((visibility("hidden"))) int s3;')
        member = self.cc('member', 'int s3=4003; int archive_marker=1; extern int effect; '
                         '__attribute__((constructor)) static void initialize(void){effect++;}')
        archive = self.archive('provider', [member])
        main = self.cc('main', '#include <stdio.h>\nextern int s3; int effect; '
                       'int main(void){printf("%d %d\\n",s3,effect);return 0;}')
        for flavor in ['bald', 'ld.lld']:
            for kind, source in [('initialized', 'int s3=90003;'), ('weak', '__attribute__((weak)) int s3=90003;'),
                                 ('bss', 'int s3;')]:
                library = self.library('case1309_' + kind, source)
                for tentative in [common, hidden]:
                    expected = '90003 0\n' if kind == 'initialized' and tentative == common else '4003 1\n'
                    self.compare_runtime(flavor, [tentative, main, library, '-Wl,--no-as-needed', archive],
                                         ['-Wl,--as-needed'], ['s3', 'archive_marker'], expected)

    def test_f1310_group_revisits_common_that_replaced_weak_definition(self):
        a = self.cc('A', 'int s5=5005; int archive_marker=1; extern int effect; '
                    '__attribute__((constructor)) static void initialize(void){effect++;}')
        d = self.cc('D', 'int s6=6; extern int s4; void *rd=&s4;')
        b = self.cc('B', '__attribute__((weak)) int s5=7005; int s7=1; extern int s6; void *rb=&s6;')
        c = self.cc('C', 'int s5; int s4=8004;')
        archive = self.archive('chain', [a, d, b, c])
        main = self.cc('main', '#include <stdio.h>\nextern int s5 __attribute__((weak)),s7 __attribute__((weak)); int effect; '
                       'int main(void){printf("%d %d %d\\n",&s5?s5:-1,&s7?s7:-1,effect);return 0;}')
        for flavor in ['bald', 'ld.lld']:
            for grouped in [False, True]:
                objects = (['-Wl,--start-group', archive, '-Wl,--end-group'] if grouped else [archive])
                self.compare_runtime(flavor, [*objects, main], ['-Wl,-u,s7'],
                                     ['s5', 's7', 'archive_marker'], '5005 1 1\n' if grouped else '0 1 0\n')

    def test_f1310_strong_and_weak_reference_boundaries(self):
        a = self.cc('A', 'int s5=5005; int archive_marker=1; extern int effect; '
                    '__attribute__((constructor)) static void initialize(void){effect++;}')
        d = self.cc('D', 'int s6=6; extern int s4; void *rd=&s4;')
        b = self.cc('B', 'int s5=7005; int s7=1; extern int s6; void *rb=&s6;')
        c = self.cc('C', 'int s5; int s4=8004;')
        strong_archive = self.archive('strong-chain', [a, d, b, c])
        main = self.cc('main', '#include <stdio.h>\nextern int s5 __attribute__((weak)),s7 __attribute__((weak)); int effect; '
                       'int main(void){printf("%d %d %d\\n",&s5?s5:-1,&s7?s7:-1,effect);return 0;}')
        earlier = self.archive('earlier', [a])
        common = self.cc('common-only', 'int s5; int s7=1;')
        later = self.archive('later', [common])
        for flavor in ['bald', 'ld.lld']:
            self.compare_runtime(flavor, [main, '-Wl,--start-group', strong_archive, '-Wl,--end-group'],
                                 ['-Wl,-u,s7'], ['s5', 's7', 'archive_marker'], '7005 1 0\n')
            self.compare_runtime(flavor, [main, '-Wl,--start-group', earlier, later, '-Wl,--end-group'],
                                 ['-Wl,-u,s7'], ['s5', 's7', 'archive_marker'], '0 1 0\n')


if __name__ == '__main__':
    import unittest
    unittest.main()
