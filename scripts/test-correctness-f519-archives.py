#!/usr/bin/env python3
"""Reference/runtime checks for native archive, weak and COMMON precedence."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit


class Archives(Audit):
    def test_f530_regular_strong_definition_blocks_unread_common_upgrade(self):
        start = self.obj('start', '.globl _start\n_start: mov s0(%rip),%edi\nmov $60,%eax\nsyscall\n')
        common = self.obj('common', '.comm s0,8,8\n')
        earlier = self.obj('earlier', '.comm s0,8,8\n.data\n.globl unused\nunused: .quad 9\n')
        definition = self.obj('definition', '.data\n.globl s0\ns0: .quad 21\n')
        upgrade = self.obj('upgrade', '.data\n.globl s0,pulled_upgrade\ns0: .quad 31\npulled_upgrade: .quad 1\n')
        first, second = self.root / 'first.a', self.root / 'second.a'
        self.checked(['ar', 'rcs', first, earlier])
        self.checked(['ar', 'rcs', second, upgrade])
        for inputs in [[common, first, definition, second], [definition, common, first, second],
                       [common, definition, first, second], [common, definition, second]]:
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, image = self.link(flavor, [start, *inputs], reference=reference)
                    self.assertEqual(result.returncode, 0, (flavor, reference, inputs, result.stderr))
                    self.assertEqual(self.tool([image]).returncode, 21)
                    self.assertNotIn(b'pulled_upgrade', self.checked(['nm', image]))

    def test_f535_lld_dso_after_archive_extracts_despite_earlier_weak_reference(self):
        start = self.obj('dynamic-start', '.globl _start\n_start: call get@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        weak = self.obj('weak', '.data\n.weak s0\n.quad s0\n')
        dynamic = self.obj('dynamic', '.globl get\nget: mov s0@GOTPCREL(%rip),%rax\nmov (%rax),%eax\nret\n')
        library = self.root / 'libprovider.so'
        self.checked(['ld', '-shared', dynamic, '-soname', 'libprovider.so', '-o', library])
        for common in [False, True]:
            member = self.obj('member', '.comm s0,8,8\n' if common else '.data\n.globl s0\ns0: .quad 5\n')
            archive = self.root / 'member.a'
            archive.unlink(missing_ok=True)
            self.checked(['ar', 'rcs', archive, member])
            for after in [False, True]:
                inputs = [start, weak, archive, library] if after else [start, weak, library, archive]
                for reference in [True, False]:
                    result, image = self.link('ld.lld', inputs, ['-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2',
                                                               '-rpath', self.root], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    symbols = self.checked(['nm', '--defined-only', image])
                    self.assertEqual(any(line.endswith(b' s0') for line in symbols.splitlines()), after)
                    if after:
                        self.assertEqual(self.tool([image]).returncode, 0 if common else 5)

    def test_f533_group_rescan_promotes_weak_only_names_to_strong(self):
        main = self.obj('main', '.globl _start\n.weak s0,s1\n_start:\n'
                        'lea s0(%rip),%rax\ntest %rax,%rax\njz absent\nmov (%rax),%rdi\n'
                        'lea s1(%rip),%rax\ntest %rax,%rax\njz absent\nadd (%rax),%rdi\njmp done\n'
                        'absent: mov $99,%edi\ndone: mov $60,%eax\nsyscall\n')
        for provider in ['common', 'strong', 'weak']:
            source = '.comm s0,8,8\n.comm s1,8,8\n' if provider == 'common' else (
                '.data\n.' + ('weak' if provider == 'weak' else 'globl') +
                ' s0,s1\ns0: .quad 20\ns1: .quad 21\n')
            member = self.obj('provider', source)
            archive = self.root / 'providers.a'
            archive.unlink(missing_ok=True)
            self.checked(['ar', 'rcs', archive, member])
            for later in ['strong', 'weak', 'common']:
                text = '.comm s0,8,8\n.comm s1,8,8\n' if later == 'common' else (
                    '.data\n' + ('.weak s0,s1\n' if later == 'weak' else '') + '.quad s0,s1\n')
                following = self.obj('following', text)
                expected = 99 if later == 'weak' else 0 if later == 'common' or provider == 'common' else 41
                for flavor in ['bald', 'ld.lld']:
                    for reference in [True, False]:
                        result, image = self.link(flavor, [main, '--start-group', archive, following, '--end-group'],
                                                  reference=reference)
                        self.assertEqual(result.returncode, 0, (provider, later, flavor, result.stderr))
                        self.assertEqual(self.tool([image]).returncode, expected, (provider, later, flavor))


if __name__ == '__main__':
    Archives.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
