#!/usr/bin/env python3
"""NOREF keeps DLL dependencies named only by undefined COFF symbols."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class NoRef(unittest.TestCase):
    def test_symbol_table_only_imports_and_ref_control(self):
        with tempfile.TemporaryDirectory(prefix='bald-pe-noref-') as directory:
            root=Path(directory)
            (root/'lld-link').symlink_to(BINARY)
            def run(args):
                r=subprocess.run(list(map(str,args)),cwd=root,capture_output=True,text=True,
                    timeout=60,env=dict(os.environ,BALD_CACHE='0'))
                self.assertEqual(r.returncode,0,r.stderr);return r.stdout
            (root/'a.s').write_text('.text\n.globl entry\nentry:movl $1,%eax\nret\n')
            (root/'s.s').write_text('.globl yfn\n')
            for source in ['a','s']:
                run(['clang','-target','x86_64-pc-windows-msvc','-c',source+'.s','-o',source+'.o'])
            (root/'y.def').write_text('LIBRARY y.dll\nEXPORTS\nyfn\n')
            run(['llvm-dlltool','-m','i386:x86-64','-d','y.def','-l','y.lib'])
            for driver in [root/'lld-link',reference_lld('lld-link')]:
                for option in ['/opt:noref','/debug','/opt:ref']:
                    with self.subTest(driver=str(driver),option=option):
                        run([driver,'/dll','/entry:entry','/nodefaultlib','/noimplib',option,
                            'a.o','s.o','y.lib','/out:out.dll'])
                        imports=run(['llvm-readobj','--coff-imports','out.dll'])
                        self.assertEqual('yfn' in imports,option!='/opt:ref',imports)
if __name__=='__main__':unittest.main()
