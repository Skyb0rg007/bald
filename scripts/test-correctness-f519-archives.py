#!/usr/bin/env python3
"""Reference/runtime checks for native archive, weak and COMMON precedence."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit


class Archives(Audit):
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
