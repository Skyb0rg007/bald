#!/usr/bin/env python3
"""GNU INSERT patterns place and bracket linker-generated sections."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()


class Regressions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-f1491-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'ld').symlink_to(BINARY)
        (self.root / 'ld.lld').symlink_to(BINARY)

    def run_tool(self, *args, code=0):
        result = subprocess.run(list(map(str, args)), cwd=self.root, text=True,
                                capture_output=True, timeout=90,
                                env=dict(os.environ, BALD_CACHE='0'))
        if code is not None:
            self.assertEqual(result.returncode, code, f'{getattr(self, 'case', None)} {args}\n{result.stderr}')
        return result.stdout if code is not None else result

    def source(self, name, text):
        (self.root / name).write_text(text)

    def link(self, own, *args):
        selector = ['-B' + str(self.root)] if own else ['-fuse-ld=bfd']
        self.run_tool('gcc', *selector, *args, '-o', 'out')

    def test_f1491_insert_linker_made(self):
        self.source('main.c', 'extern char begin[],end[]; int exported=5; int main(void){return end>begin?0:1;}')
        for section in ('.dynsym', '.dynstr', '.gnu.hash', '.got'):
            for renamed in (False, True):
                host = '.mydyn' if renamed else section
                for position in ('BEFORE .data', 'AFTER .text'):
                    self.source('insert.lds', f'SECTIONS {{ {host} : {{ begin = .; *({section}) end = .; }} }} INSERT {position};')
                    for own in (False, True):
                        self.case = (section, renamed, position, own)
                        self.link(own, '-O1', 'main.c', '-rdynamic', '-Wl,-T,insert.lds,--hash-style=gnu')
                        self.run_tool(self.root / 'out')
                        symbols = self.run_tool('nm', '-n', 'out')
                        addresses = {n: int(v, 16) for v, n in re.findall(r'^(\w+) \w (begin|end)$', symbols, re.M)}
                        headers = self.run_tool('readelf', '-SW', 'out')
                        # GNU ld keeps a second, default-placed .got beside the inserted one.
                        found = {(int(a, 16), int(n, 16)) for a, n in re.findall(r'\]\s+' + re.escape(host) + r'\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)', headers)}
                        self.assertIn((addresses['begin'], addresses['end'] - addresses['begin']), found, headers)


if __name__ == '__main__':
    unittest.main()
