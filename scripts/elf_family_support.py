"""Fixture helpers shared by the ELF family regression scripts.

Importing this loads test-cataloged-options.py, which takes bald's path from
``sys.argv[1]``.
"""
from script_support import load_script

cataloged = load_script('test-cataloged-options.py', 'elf_family_cataloged')
GNU = cataloged.GNU


class Fixture:
    """A scratch directory with ``entry.o`` and bald links; mix in before ``unittest.TestCase``."""
    setUp = cataloged.CatalogedOptions.setUp
    run_tool = cataloged.CatalogedOptions.run_tool
    obj = cataloged.CatalogedOptions.obj
    elf_linkers = cataloged.CatalogedOptions.elf_linkers
    read = cataloged.CatalogedOptions.read

    def dso(self, name, source):
        obj = self.obj(name, source)
        self.run_tool([GNU, '-shared', '-o', name + '.so', '-soname', name + '.so', obj])
        return name + '.so'

    def symbol(self, name):
        rows = [line.split() for line in self.read('-sW').splitlines() if line.split()[-1:] == [name]]
        self.assertTrue(rows, name)
        return rows[-1]
