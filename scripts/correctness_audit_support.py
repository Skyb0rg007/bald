"""Common command and retained/fresh helpers for explicit correctness audits."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from script_support import require_gnu_ld

class AuditBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-penultimate-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.serial = 0

    def run_tool(self, args, ok=True, cache=False):
        r = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True,
                           text=True, timeout=120, env=dict(os.environ,
                           BALD_CACHE=str(self.root/'cache') if cache else '0'))
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
        if cache and os.environ.get('BALD_AUDIT_LOG'):
            with open(os.environ['BALD_AUDIT_LOG'], 'a') as log:
                log.write(' '.join(map(str,args))+'\n'+r.stderr+'\n')
        return r

    def source(self, name, text, flags=()):
        p = self.root/name
        p.write_text(text)
        o = p.with_suffix('.o')
        self.run_tool(['clang', '-target', 'x86_64-linux-gnu', *flags, '-c', p, '-o', o])
        return o

    def link(self, driver, objects, flags=(), ok=True, output=None, cache=False):
        if driver == 'gnu':
            require_gnu_ld(self)
        self.serial += 1
        out = output or self.root/f'out{self.serial}'
        cmd = {'gnu':['ld'], 'lld':[self.lld], 'bald-gnu':[self.bald, '--no-fork'],
               'bald-lld':[self.bald, '-flavor', 'gnu', '--no-fork']}[driver]
        r = self.run_tool([*cmd, *flags, *objects, '-o', out], ok, cache)
        return out, r

    def retained(self, driver, objects, flags=(), output=None):
        out,r=self.link(driver,objects,[*flags,'--stats'],output=output,cache=True)
        expected=out.read_bytes()
        self.link(driver,objects,flags,output=out,cache=False)
        self.assertEqual(out.read_bytes(),expected,'retained result differs from fresh output')
        return out,r
