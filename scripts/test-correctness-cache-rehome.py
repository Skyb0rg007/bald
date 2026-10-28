#!/usr/bin/env python3
"""A retained cache must revalidate its current namespace after being moved."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from bench_env import controlled_environment

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--bin-dir',type=Path,required=True)
options,remaining=parser.parse_known_args()
BIN=options.bin_dir.resolve()


class RehomedNamespace(unittest.TestCase):
    def run_link(self,command,cache,cwd):
        environment=controlled_environment();environment['BALD_CACHE']=str(cache)
        return subprocess.run(list(map(str,command)),cwd=cwd,env=environment,capture_output=True,timeout=60)

    def check_case(self,root,backend,universal,chroot=False):
        root.mkdir()
        inputs=root/'input';inputs.mkdir()
        victim=inputs/'cache.victim.o'
        source=root/('input.c' if backend=='wasm' else 'input.s')
        source.write_text('int entry(void){return 42;}\n' if backend=='wasm' else
                          '.globl _start\n_start:mov $42,%edi\nmov $60,%eax\nsyscall\n')
        compile=['clang',*(['--target=wasm32-unknown-unknown','-O2'] if backend=='wasm' else []),'-c',source,'-o',victim]
        result=subprocess.run(list(map(str,compile)),capture_output=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr)
        frozen_input=victim.read_bytes()
        driver=BIN/('bald' if universal else 'bald-wasm' if backend=='wasm' else 'bald-elf')
        command=[driver,*(['--wasm'] if universal and backend=='wasm' else []),
                 *(['--no-fork'] if backend=='elf' else []),'--threads=1','--stats','--incremental',
                 *(['--no-entry','--export=entry'] if backend=='wasm' else []),
                 *(['--chroot='+str(root)] if chroot else []),
                 '/input/cache.victim.o' if chroot else victim,'-o','out']
        previous=inputs/'state'
        for phase in ['prime','null']:
            result=self.run_link(command,previous,root)
            self.assertEqual(result.returncode,0,result.stderr)
            if phase=='null':self.assertIn(b'null-link:',result.stderr)
        frozen_output=(root/'out').read_bytes()
        # Fresh and retained output use the same incremental geometry.
        (root/'fresh').mkdir()
        fresh=[*command[:-1],'fresh/out']
        result=self.run_link(fresh,'off',root)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual((root/'fresh'/'out').read_bytes(),frozen_output)
        if backend=='elf':
            self.assertEqual(subprocess.run([root/'out'],timeout=10).returncode,42)
        else:
            node=shutil.which('node');self.assertIsNotNone(node,'Node is required for the Wasm runtime proof')
            javascript="const fs=require('fs');WebAssembly.instantiate(fs.readFileSync(process.argv[1])).then(({instance})=>{if(instance.exports.entry()!==42)process.exit(1)}).catch(e=>{console.error(e);process.exit(1)});"
            self.assertEqual(subprocess.run([node,'-e',javascript,str(root/'out')],capture_output=True,timeout=15).returncode,0)
        # Move the accepted cache and all side files without changing argv,
        # output, or any recorded input's bytes or identity.
        current=inputs/'cache'
        copied=[]
        for path in inputs.glob('state*'):
            if path.is_file():
                destination=inputs/('cache'+path.name[len('state'):])
                shutil.copy2(path,destination);copied.append(destination.name)
        self.assertIn('cache',copied)
        result=self.run_link(command,current,root)
        self.assertNotEqual(result.returncode,0,'a moved cache reused a now-reserved input name')
        self.assertNotIn(b'null-link:',result.stderr)
        self.assertIn(b'BALD_CACHE',result.stderr)
        self.assertIn(b'namespace',result.stderr)
        self.assertEqual(victim.read_bytes(),frozen_input)
        if (root/'out').exists():self.assertEqual((root/'out').read_bytes(),frozen_output)
        # A valid namespace still recovers through a full link or null proof.
        recovered=self.run_link(command,previous,root)
        self.assertEqual(recovered.returncode,0,recovered.stderr)
        self.assertEqual((root/'out').read_bytes(),frozen_output)

    def test_rehomed_caches_recheck_unchanged_elf_and_wasm_inputs(self):
        with tempfile.TemporaryDirectory(prefix='bald-cache-rehome-') as directory:
            for backend in ['elf','wasm']:
                for universal in [False,True]:
                    with self.subTest(backend=backend,universal=universal):
                        self.check_case(Path(directory)/(backend+str(universal)),backend,universal)

    def test_rehomed_native_cache_checks_the_chrooted_input_namespace(self):
        with tempfile.TemporaryDirectory(prefix='bald-cache-rehome-root-') as directory:
            for universal in [False,True]:
                with self.subTest(universal=universal):
                    self.check_case(Path(directory)/str(universal),'elf',universal,True)


if __name__=='__main__':unittest.main(argv=[__file__,*remaining])
