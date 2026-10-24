#!/usr/bin/env python3
"""F155: hermetic search-source precedence and runtime path identity."""
import itertools
import os
import platform
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from correctness_elf_support import Elf
from reference_lld import reference_lld
BALD=str(Path(sys.argv.pop(1)).resolve());LLD=str(reference_lld('ld.lld'))

@unittest.skipUnless(sys.platform=='linux' and platform.machine()=='x86_64', 'requires x86-64 Linux toolchains')
class Search(unittest.TestCase):
    maxDiff=None
    def setUp(self):
        t=tempfile.TemporaryDirectory(prefix='bald-f155-');self.addCleanup(t.cleanup);self.root=Path(t.name)
        for n in ['ld','ld.lld']:(self.root/n).symlink_to(BALD)
        self.commands={'gnu':['ld'],'lld':[LLD],'bald-gnu':[self.root/'ld','--no-fork'],
                       'bald-lld':[self.root/'ld.lld','--no-fork']}

    def run_tool(self,args,env=None,ok=True):
        environ=dict(os.environ,BALD_CACHE='0');environ.pop('LD_RUN_PATH',None)
        if env:environ.update(env)
        r=subprocess.run(list(map(str,args)),cwd=self.root,env=environ,capture_output=True,timeout=45)
        if ok:self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        return r

    def obj(self,name,source):
        p=self.root/(name+'.s');p.parent.mkdir(parents=True,exist_ok=True);p.write_text(source)
        out=p.with_suffix('.o');self.run_tool(['clang','-c',p,'-o',out]);return out

    def dynamic_paths(self,path):
        e=Elf(path);header=e.sections['.dynamic'];strings=e.section_bytes(e.headers[header[6]])
        return [(tag,e.string(strings,value)) for at in range(header[4],header[4]+header[5],header[9])
                for tag,value in [struct.unpack_from('<qQ',e.data,at)] if tag in [15,29]]

    def test_rpath_fallback_dedup_empty_components_and_warm_environment(self):
        obj=self.obj('shared','.data\n.globl marker\nmarker: .long 1\n')
        sequences=[[],[''],['a'],['a::b'],[':'],['a','a'],['a:b','b'],['a:b','a'],['a',''],['','a'],['a','','b'],['a','b','a']]
        differences=[]
        for lld in [False,True]:
            reference='lld' if lld else 'gnu';candidate='bald-lld' if lld else 'bald-gnu'
            for new in [False,True]:
                for sequence in sequences:
                    flags=['-shared','--enable-new-dtags' if new else '--disable-new-dtags',
                           *[arg for item in sequence for arg in ['-rpath',item]]]
                    for fallback in [None,'',':env::other:','changed']:
                        expected=self.root/'reference';actual=self.root/'retained'
                        env={} if fallback is None else {'LD_RUN_PATH':fallback}
                        self.run_tool([*self.commands[reference],*flags,obj,'-o',expected],env)
                        for repeated in range(2):
                            r=self.run_tool([*self.commands[candidate],*flags,obj,'--stats','-o',actual],
                                            dict(env,BALD_CACHE=str(self.root/'cache')))
                            if self.dynamic_paths(actual)!=self.dynamic_paths(expected):
                                differences.append((candidate,new,sequence,fallback,self.dynamic_paths(actual),self.dynamic_paths(expected)))
                            if repeated:self.assertIn(b'null-link:',r.stderr)
                        retained=actual.read_bytes()
                        self.run_tool([*self.commands[candidate],*flags,obj,'-o',actual],env)
                        self.assertEqual(actual.read_bytes(),retained)

        self.assertEqual(differences,[])

    def test_library_directory_y_sysroot_and_current_directory_precedence(self):
        start=self.obj('entry','.text\n.globl _start\n_start: call choice\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for folder,value in [('a',11),('b',22),('.',33),('sysroot/usr/lib',44)]:
            obj=self.obj(folder+'/choice',f'.text\n.globl choice\nchoice: mov ${value},%eax\nret\n')
            self.run_tool(['ar','rcs',self.root/folder/'libchoice.a',obj])
        cases=[(['-La','-Lb'],11),(['-Lb','-La'],22),(['-La','-La','-Lb'],11),
               (['-L.','-La'],33),(['-L','','-Lb'],22),(['--sysroot='+str(self.root/'sysroot'),'-L=/usr/lib'],44)]
        for driver,cmd in self.commands.items():
            extras=[] if 'lld' in driver else [(['-Y','b:a'],22),(['-Y',':b'],22),(['-Y','b:'],22),
                       (['-Y','P,b','-La'],11),(['-La','-Y','P,b'],11),(['-Y','a','-Y','b'],22)]
            for flags,value in [*cases,*extras]:
                out=self.root/'choice'
                self.run_tool([*cmd,*flags,start,'-lchoice','-o',out])
                expected=33 if 'lld' in driver and flags==['-L','','-Lb'] else value
                self.assertEqual(self.run_tool([out],ok=False).returncode,expected,(driver,flags))

    def test_transitive_provider_search_source_precedence_and_empty_components(self):
        entry=self.obj('main','.text\n.globl _start\n_start: call parent\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        parent=self.obj('parent','.text\n.globl parent\nparent: jmp dep@PLT\n')
        good=self.obj('good','.text\n.globl dep\ndep: mov $11,%eax\nret\n')
        bad=self.obj('bad','.text\n.globl other\nother: ret\n')
        for folder,obj in [('a',good),('b',bad)]:
            (self.root/folder).mkdir()
            self.run_tool(['ld','-shared','-soname','libdep.so',obj,'-o',self.root/folder/'libdep.so'])
        (self.root/'libdep.so').write_bytes((self.root/'b/libdep.so').read_bytes())
        parent_so=self.root/'libparent.so'
        self.run_tool(['ld','-shared','-soname','libparent.so',parent,'--no-as-needed','-La','-ldep','-o',parent_so])
        cases=[(['-rpath-link','a','-rpath','b'],{}),(['-rpath-link','b','-rpath','a'],{}),
               ([],{'LD_RUN_PATH':'a'}),(['-rpath','b'],{'LD_RUN_PATH':'a'}),
               ([],{'LD_LIBRARY_PATH':'a'}),([],{'LD_RUN_PATH':':a'}),([],{'LD_RUN_PATH':'a:'}),
               (['-rpath-link',':a'],{}),(['-rpath-link','a:'],{}),(['-La'],{})]
        for flags,env in cases:
            outcomes=[]
            for driver in ['gnu','bald-gnu']:
                out=self.root/'transitive'
                r=self.run_tool([*self.commands[driver],'-dynamic-linker','/lib64/ld-linux-x86-64.so.2',*flags,entry,parent_so,'-o',out],env,False)
                outcomes.append(r.returncode==0)
                if r.returncode==0:
                    # Runtime search is independently fixed to the good provider;
                    # this tests execution without confusing link-time paths.
                    runtime=dict(env,LD_LIBRARY_PATH=str(self.root/'a')+':'+str(self.root))
                    self.assertEqual(self.run_tool([out],runtime,False).returncode,11)
            self.assertEqual(outcomes[0],outcomes[1],(flags,env,outcomes))

if __name__=='__main__':unittest.main()
