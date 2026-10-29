#!/usr/bin/env python3
"""A retained cache must revalidate its current namespace after being moved."""
import argparse
import fcntl
import hashlib
import json
import struct
import sys
import time
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from bench_env import controlled_environment

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--bin-dir',type=Path,required=True)
parser.add_argument('--report',type=Path)
options,remaining=parser.parse_known_args()
BIN=options.bin_dir.resolve()
WITNESSES=[]


class RehomedNamespace(unittest.TestCase):
    def run_link(self,command,cache,cwd):
        environment=controlled_environment();environment['BALD_CACHE']=str(cache)
        result=subprocess.run(list(map(str,command)),cwd=cwd,env=environment,capture_output=True,timeout=60)
        # Wasm publishes output before its forked child finishes cache recording.
        # Rehoming and cleanup require the existing recording lock to be released.
        recording=Path(str(command[-1])+'.bald-cache.lock')
        if not recording.is_absolute():recording=cwd/recording
        if recording.exists():
            with recording.open('rb') as lock:fcntl.flock(lock,fcntl.LOCK_EX)
        return result

    def check_case(self,root,backend,universal,chroot=False,storage="direct",valid_rehome=False):
        root.mkdir()
        inputs=root/'input';inputs.mkdir()
        victim=inputs/('state.victim.o' if storage=='parent' else 'cache.member.o' if storage=='member' else 'cache.victim.o')
        source=root/('input.c' if backend=='wasm' else 'input.s')
        source.write_text('int entry(void){return 42;}\n' if backend=='wasm' else
                          '.globl _start\n_start:mov $42,%edi\nmov $60,%eax\nsyscall\n')
        compile=['clang',*(['--target=wasm32-unknown-unknown','-O2'] if backend=='wasm' else []),'-c',source,'-o',victim]
        result=subprocess.run(list(map(str,compile)),capture_output=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr)
        frozen_inputs={victim:victim.read_bytes()}
        input_arguments=['/input/cache.victim.o' if chroot else victim]
        moved_name='state' if storage=='parent' else 'cache'
        if storage in ['alias','parent']:
            alias=inputs/'alias.o';alias.symlink_to(victim.name)
            input_arguments=[alias]
            # Exercise the >=64 input-snapshot shortcut as well as full opens.
            padding=root/('padding.c' if backend=='wasm' else 'padding.s')
            padding.write_text('' if backend=='wasm' else '.weak __cache_padding\n.data\n__cache_padding:\n.space 8192\n')
            empty=inputs/'empty.o'
            result=subprocess.run(list(map(str,['clang',*(['--target=wasm32-unknown-unknown'] if backend=='wasm' else []),'-c',padding,'-o',empty])),capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr)
            for i in range(65):
                path=inputs/('padding'+str(i)+'.o');shutil.copy2(empty,path);input_arguments.append(path)
        elif storage!='direct':
            archive=inputs/('libordinary.a' if storage=='member' else 'libcache.a')
            result=subprocess.run(['llvm-ar','crsT' if storage!='archive' else 'crs',archive,victim],capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr)
            frozen_inputs[archive]=archive.read_bytes()
            input_arguments=['--undefined=_start','-L'+str(inputs),'-lordinary' if storage=='member' else '-lcache']
            moved_name='cache' if storage=='member' else 'libcache'
        driver=BIN/('bald' if universal else 'bald-wasm' if backend=='wasm' else 'bald-elf')
        command=[driver,*(['--wasm'] if universal and backend=='wasm' else []),
                 *(['--no-fork'] if backend=='elf' else []),'--threads=1','--stats','--incremental',
                 *(['--no-entry','--export=entry'] if backend=='wasm' else []),
                 *(['--chroot='+str(root)] if chroot else []),
                 *input_arguments,'-o','out']
        witness={'backend':backend,'universal':universal,'storage':storage,'chroot':chroot,'valid_rehome':valid_rehome,'command':list(map(str,command)),'complete':False}
        WITNESSES.append(witness)
        previous=inputs/'state'
        if storage=='parent':
            safe=root/'safe';safe.mkdir()
            location=root/'cache-location';location.symlink_to(safe,target_is_directory=True)
            previous=Path('cache-location/state')
        if storage in ['alias','parent']:time.sleep(.05) # Expire the 25ms racy-file interval before recording snapshots.
        for phase in ['prime','null']:
            result=self.run_link(command,previous,root)
            self.assertEqual(result.returncode,0,result.stderr)
            if phase=='null':self.assertIn(b'null-link:',result.stderr)
        if storage in ['alias','parent'] and backend=='elf':
            cache_file=previous if previous.is_absolute() else root/previous
            header=cache_file.read_bytes();self.assertEqual(header[:8],b'BALDHCE\0')
            entries=struct.unpack_from('<Q',header,16)[0]
            self.assertGreaterEqual(entries,64,'fixture must reach the cache INDEX threshold')
            snapshot=Path(str(cache_file)+'.inputs');self.assertTrue(snapshot.is_file(),'fixture must publish a snapshot pool')
            image=snapshot.read_bytes();self.assertEqual(image[:8],b'BISNAP\0\x02')
            self.assertIn(victim.read_bytes(),image,'the guarded symlink target must be a snapshot candidate')
            witness.update(index_entries=entries,snapshot_bytes=len(image),snapshot_sha256=hashlib.sha256(image).hexdigest(),snapshot_eligible=True)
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
        if valid_rehome:moved_name='unreserved'
        current=inputs/moved_name
        copied=[]
        cache_parent=root/previous.parent if not previous.is_absolute() else previous.parent
        for path in cache_parent.glob('state*'):
            if path.is_file():
                destination=inputs/(moved_name+path.name[len('state'):])
                shutil.copy2(path,destination);copied.append(destination.name)
        self.assertIn(moved_name,copied)
        if storage=='parent':
            (root/'cache-location').unlink();(root/'cache-location').symlink_to(inputs,target_is_directory=True)
            current=previous
        result=self.run_link(command,current,root)
        if valid_rehome:
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn(b'null-link:',result.stderr,'a new namespace must establish its own proof')
            repeat=self.run_link(command,current,root)
            self.assertEqual(repeat.returncode,0,repeat.stderr);self.assertIn(b'null-link:',repeat.stderr)
        else:
            self.assertNotEqual(result.returncode,0,'a moved cache reused a now-reserved input name')
            self.assertNotIn(b'null-link:',result.stderr)
            self.assertIn(b'BALD_CACHE',result.stderr)
            self.assertIn(b'namespace',result.stderr)
        for path,data in frozen_inputs.items():self.assertEqual(path.read_bytes(),data)
        if (root/'out').exists():self.assertEqual((root/'out').read_bytes(),frozen_output)
        # A valid namespace still recovers through a full link or null proof.
        if storage=='parent':
            (root/'cache-location').unlink();(root/'cache-location').symlink_to(safe,target_is_directory=True)
        recovered=self.run_link(command,previous,root)
        self.assertEqual(recovered.returncode,0,recovered.stderr)
        self.assertEqual((root/'out').read_bytes(),frozen_output)
        witness['complete']=True

    def test_rehomed_caches_recheck_unchanged_elf_and_wasm_inputs(self):
        with tempfile.TemporaryDirectory(prefix='bald-cache-rehome-') as directory:
            for backend in ['elf','wasm']:
                for universal in [False,True]:
                    with self.subTest(backend=backend,universal=universal):
                        self.check_case(Path(directory)/(backend+str(universal)),backend,universal)

    def test_rehomed_cache_rechecks_searched_archives_and_external_thin_members(self):
        with tempfile.TemporaryDirectory(prefix='bald-cache-rehome-search-') as directory:
            for storage in ['archive','thin','member']:
                for universal in [False,True]:
                    with self.subTest(storage=storage,universal=universal):
                        self.check_case(Path(directory)/(storage+str(universal)),'elf',universal,storage=storage)

    def test_rehomed_cache_rechecks_symlink_targets(self):
        with tempfile.TemporaryDirectory(prefix='bald-cache-rehome-alias-') as directory:
            for storage in ['alias','parent']:
                for backend in ['elf','wasm']:
                    for universal in [False,True]:
                        with self.subTest(storage=storage,backend=backend,universal=universal):
                            self.check_case(Path(directory)/(storage+backend+str(universal)),backend,universal,storage=storage)

    def test_valid_rehome_rebuilds_then_proves_null(self):
        with tempfile.TemporaryDirectory(prefix='bald-cache-rehome-valid-') as directory:
            for backend in ['elf','wasm']:
                for universal in [False,True]:
                    with self.subTest(backend=backend,universal=universal):
                        self.check_case(Path(directory)/(backend+str(universal)),backend,universal,valid_rehome=True)

    def test_rehomed_native_cache_checks_the_chrooted_input_namespace(self):
        with tempfile.TemporaryDirectory(prefix='bald-cache-rehome-root-') as directory:
            for universal in [False,True]:
                with self.subTest(universal=universal):
                    self.check_case(Path(directory)/str(universal),'elf',universal,True)


if __name__=='__main__':
    result=unittest.main(argv=[__file__,*remaining],exit=False).result
    if options.report:
        options.report.write_text(json.dumps({'methods':result.testsRun,'subcases':len(WITNESSES),'successful':result.wasSuccessful(),'witnesses':WITNESSES},indent=2)+'\n')
    sys.exit(not result.wasSuccessful())
