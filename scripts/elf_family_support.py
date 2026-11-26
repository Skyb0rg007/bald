"""Fixture helpers shared by the ELF family regression scripts.

Importing this takes bald's path from ``sys.argv[1]``.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from reference_lld import reference_lld
from script_support import require_gnu_ld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('ld.lld')
LLD_LINK = reference_lld('lld-link')
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')


class Fixture:
    """A scratch directory with ``entry.o`` and bald links; mix in before ``unittest.TestCase``."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-elf-family-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ['bald', 'ld.lld', 'lld-link']:
            (self.root / name).symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')
        self.obj('entry', '.text\n.globl _start\n_start: ret\n'
                 '.data\n.globl datum\ndatum: .quad 1\n'
                 '.section .note.GNU-stack,"",@progbits\n')

    def run_tool(self, args, success=True):
        if str(args[0]) == GNU:
            require_gnu_ld(self, GNU)
        if args[0] == 'readelf' and not shutil.which('readelf'):
            args = [shutil.which('greadelf') or 'llvm-readelf', *args[1:]]
        if Path(args[0]).parent == self.root and Path(args[0]).name in ['bald', 'ld.lld', 'lld-link']:
            args = [args[0], '--no-fork', *args[1:]]
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, f'{args}:\n{result.stderr}')
        return result

    def obj(self, name, source, target='x86_64-linux-gnu'):
        (self.root / f'{name}.s').write_text(source)
        self.run_tool(['clang', f'--target={target}', '-c', f'{name}.s', '-o', f'{name}.o'])
        return f'{name}.o'

    def elf_linkers(self):
        return [(GNU, self.root / 'bald'), (LLD, self.root / 'ld.lld')]

    def read(self, *args):
        return self.run_tool(['readelf', *args, 'out']).stdout

    def dso(self, name, source):
        obj = self.obj(name, source)
        self.run_tool([GNU, '-shared', '-o', name + '.so', '-soname', name + '.so', obj])
        return name + '.so'

    def symbol(self, name):
        rows = [line.split() for line in self.read('-sW').splitlines() if line.split()[-1:] == [name]]
        self.assertTrue(rows, name)
        return rows[-1]
