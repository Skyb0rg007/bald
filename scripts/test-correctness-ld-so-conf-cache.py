#!/usr/bin/env python3
"""Indirect DSO include-glob changes invalidate otherwise-null links."""
import os
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class ConfigGlobs(Audit):
    def test_add_remove_rename_and_restored_directory_times(self):
        provider = self.obj('provider', '.text\n.globl lfun\n.type lfun,@function\nlfun:jmp cb1@PLT\n')
        consumer = self.obj('consumer', '.text\n.globl afun\n.type afun,@function\nafun:jmp lfun@PLT\n')
        main = self.obj('main', '.text\n.globl _start\n_start:call afun@PLT;mov $60,%eax;syscall\n.globl cb1\n.type cb1,@function\ncb1:ret\n')
        etc = self.root / 'sr/etc'
        target = self.root / 'sr/opt/x'
        etc.mkdir(parents=True)
        target.mkdir(parents=True)
        self.checked(['ld', '-shared', '-soname=libl.so', provider, '-o', target/'libl.so'])
        library = self.root/'liba.so'
        self.checked(['ld', '-shared', '-soname=liba.so', consumer, target/'libl.so', '-o', library])
        flags = ['-pie', '--warn-unresolved-symbols', '--sysroot='+str(self.root/'sr')]

        def check(expected):
            reference, image = self.link('bald', [main, library], flags, output='reference', reference=True)
            self.assertEqual(reference.returncode, 0, reference.stderr)
            exports = lambda image: any(line.endswith(' cb1') and ' UND ' not in line
                                       for line in self.checked(['readelf', '--dyn-syms', '-W', image]).decode().splitlines())
            self.assertEqual(exports(image), expected)
            image, stats = self.compare('bald', [main, library], flags)
            self.assertNotIn('null-link', stats)
            self.assertEqual(exports(image), expected)
            image, stats = self.compare('bald', [main, library], flags)
            self.assertIn('null-link', stats)
            self.assertEqual(exports(image), expected)

        for pattern, directory in [('conf.d/*.conf', 'conf.d'), ('conf.*/[a-z].conf', 'conf.a')]:
            with self.subTest(pattern=pattern):
                parent = etc/directory
                parent.mkdir(exist_ok=True)
                (etc/'conf.b').mkdir(exist_ok=True)
                (etc/'ld.so.conf').write_text('include '+pattern+'\n')
                check(False)
                stamp = parent.stat()
                path = parent/'a.conf'
                path.write_text('/opt/x\n')
                os.utime(parent, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                check(True)
                other = parent/'hidden.txt'
                path.rename(other)
                check(False)
                other.rename(path)
                check(True)
                path.unlink()
                check(False)


if __name__ == '__main__':
    unittest.main()
