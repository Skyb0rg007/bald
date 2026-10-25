#!/usr/bin/env python3
"""F277: remap-file path identities, real selections and retained-file edits."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld
from script_support import require_linux_x86_64

BALD = str(Path(sys.argv.pop(1)).resolve())


class RemapFiles(unittest.TestCase):
    def test_identity_and_retained_edits(self):
        require_linux_x86_64(self)
        with tempfile.TemporaryDirectory(prefix='bald-remap-files-') as temporary:
            root = Path(temporary)
            candidate = root / 'ld.lld'
            candidate.symlink_to(BALD)
            def run(argv, cache='0'):
                process = subprocess.run(list(map(str, argv)), cwd=root,
                                         env=dict(os.environ, BALD_CACHE=cache),
                                         capture_output=True, timeout=90)
                self.assertEqual(process.returncode, 0, process.stderr.decode(errors='replace'))
                return process.stdout
            (root / 'start.s').write_text('.globl _start\n_start: call answer; mov %eax,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,"",@progbits\n')
            run(['clang', '-c', 'start.s', '-o', 'start.o'])
            for value in [11, 22]:
                (root / 'answer.s').write_text(f'.globl answer\nanswer: mov ${value},%eax; ret\n.section .note.GNU-stack,"",@progbits\n')
                run(['clang', '-c', 'answer.s', '-o', f'v{value}.o'])
            cases = [('logical.o', 'chosen#suffix.o'), ('logical#tag.o', 'chosen.o'),
                     ('logical.o', '#chosen.o'), ('logical.o', 'chosen.o#'),
                     ('logical.o', 'chosen #.o')]
            for edge in ['\u00a0', '\u2003', '\u3000', '\u0085']:
                cases.extend([(edge + 'logical.o', 'chosen.o'), ('logical.o', 'chosen.o' + edge)])
            for source, target in cases:
                for archive in [False, True]:
                    with self.subTest(source=source, target=target, archive=archive):
                        (root / source).write_bytes((root / 'v22.o').read_bytes())
                        if archive:
                            target += '.a'
                            (root / target).unlink(missing_ok=True)
                            run(['ar', 'rcs', target, 'v11.o'])
                        else:
                            (root / target).write_bytes((root / 'v11.o').read_bytes())
                        rules = f' \t# comment\r\n\r\n {source}={target} \t\r\n'
                        (root / 'rules').write_bytes(rules.encode())
                        for driver in [[candidate, '--no-fork', '--threads=1'], [reference_lld('ld.lld')]]:
                            for direct in [False, True]:
                                option = '--remap-inputs=' + source + '=' + target if direct else '--remap-inputs-file=rules'
                                for cache in ['0', str(root / 'cache'), str(root / 'cache')]:
                                    run([*driver, 'start.o', source, option, '-o', 'out'], cache)
                                    self.assertEqual(subprocess.run([root / 'out']).returncode, 11)
                        # Same arguments/output/cache; changing only the rule must change execution.
                        for replacement, expected in [('v22.o', 22), (target, 11)]:
                            (root / 'rules').write_text(f'{source}={replacement}\n')
                            run([candidate, '--no-fork', '--threads=1', 'start.o', source,
                                 '--remap-inputs-file=rules', '-o', 'out'], str(root / 'cache'))
                            self.assertEqual(subprocess.run([root / 'out']).returncode, expected)


if __name__ == '__main__':
    unittest.main()
