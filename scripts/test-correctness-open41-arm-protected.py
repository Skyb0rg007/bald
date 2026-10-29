#!/usr/bin/env python3
"""F1274: backend-specific protected COPY and canonical function-address policy."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

Audit.binary=Path(sys.argv.pop(1)).resolve()
CC='arm-linux-gnueabihf-gcc-13'


def dynamic_symbols(path):
    image=elf(path);header,records=image['sections']['.dynsym']
    strings=list(image['sections'].values())[header[6]][1];fmt=image['endian']+'IIIBBH';answer={}
    for name,value,size,info,other,section in struct.iter_unpack(fmt,records):
        label=strings[name:].split(b'\0',1)[0].decode()
        if label:answer[label]=(value,size,info,other,section)
    return answer


def relocations(path):
    image=elf(path);answer=[]
    for name,(header,data) in image['sections'].items():
        if header[1]==9:
            for offset,info in struct.iter_unpack(image['endian']+'II',data):answer.append((name,offset,info&255,info>>8))
    return answer


class ProtectedArm(Audit):
    def compile(self,name,source,flags):
        src=self.root/(name+'.c');src.write_text(source);obj=src.with_suffix('.o')
        self.checked([CC,*flags,'-c',src,'-o',obj]);return obj

    def library(self,case,mode):
        source=('__attribute__((visibility("protected"))) int pv[4]={7}; int *lib_pv(void){return pv;}' if case=='copy' else
                '__attribute__((visibility("protected"))) int pf(void){return 5;} void *lib_pf(void){return (void*)pf;}')
        obj=self.compile('library',source,[mode,'-fPIC']);path=self.root/'library.so'
        self.checked([CC,mode,'-shared',obj,'-o',path]);return path

    def driver(self,flavor,objects,flags=(),reference=False,warm=False,output='program'):
        directory=self.root/(('reference-' if reference else 'candidate-')+flavor);directory.mkdir(exist_ok=True)
        name='ld' if flavor=='bald' else 'ld.lld'
        target=Path('/usr/bin/arm-linux-gnueabihf-ld') if reference and flavor=='bald' else reference_lld('ld.lld') if reference else self.binary
        if not (directory/name).exists():(directory/name).symlink_to(target)
        path=self.root/output
        result=self.tool([CC,'-B'+str(directory)+'/',*(['-fuse-ld=lld'] if flavor=='ld.lld' else []),
                          '-no-pie',*flags,*([] if reference else ['-Wl,--no-fork,--threads=1']),
                          *(['-Wl,--incremental,--stats'] if warm and not reference else []),*objects,'-o',path],cache=warm)
        return result,path

    def runtime(self,path,expected):
        run=self.tool(['qemu-arm-static','-L','/usr/arm-linux-gnueabihf',path])
        self.assertEqual((run.returncode,run.stdout),(0,expected),run.stderr)

    def test_f1274_copy_warning_storage_split_and_pic_control(self):
        source='#include <stdio.h>\nextern int pv[]; int *lib_pv(void); int main(){pv[0]=9;printf("%d %d\\n",pv[0],lib_pv()[0]);}'
        for mode in ['-marm','-mthumb']:
            library=self.library('copy',mode)
            for pic in [False,True]:
                main=self.compile('main',source,[mode,'-fPIC' if pic else '-fno-pie'])
                for flavor in ['bald','ld.lld']:
                    for fatal in [False,True]:
                        valid=pic or flavor=='bald' and not fatal
                        flags=['-Wl,--fatal-warnings'] if fatal else []
                        for reference in [True,False]:
                            result,path=self.driver(flavor,[main,library],flags,reference=reference,warm=not reference)
                            self.assertEqual(result.returncode==0,valid,(mode,pic,flavor,fatal,result.stderr))
                            if valid:
                                self.runtime(path,b'9 9\n' if pic else b'9 7\n')
                                self.assertEqual(any(kind==20 for name,off,kind,sym in relocations(path)),not pic)
                                self.assertEqual(b'copy reloc against protected' in result.stderr,not pic)
                            elif flavor=='bald':self.assertIn(b'copy reloc against protected',result.stderr)
                            else:self.assertIn(b'pv',result.stderr)
                if not pic:
                    result,path=self.driver('bald',[main,library],['-Wl,--no-warnings'],warm=True)
                    self.assertEqual(result.returncode,0,result.stderr);self.assertNotIn(b'dangerous',result.stderr);self.runtime(path,b'9 7\n')
            main=self.compile('main',source,[mode,'-fno-pie'])
            result,path=self.driver('bald',[main,library],warm=True);self.assertEqual(result.returncode,0,result.stderr);before=path.read_bytes()
            result,path=self.driver('bald',[main,library],warm=True);self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(before,path.read_bytes())
            fresh,cold=self.driver('bald',[main,library],['-Wl,--incremental'],output='fresh-program')
            self.assertEqual(fresh.returncode,0,fresh.stderr);self.assertEqual(before,cold.read_bytes())

    def test_f1274_function_addresses_are_silent_canonical_or_pic_equal(self):
        source='#include <stdio.h>\nint pf(void);void *lib_pf(void);int main(){printf("%d %d\\n",pf(),(void*)pf==lib_pf());}'
        for mode in ['-marm','-mthumb']:
            library=self.library('function',mode)
            for pic in [False,True]:
                main=self.compile('main',source,[mode,'-fPIC' if pic else '-fno-pie'])
                for flavor in ['bald','ld.lld']:
                    for reference in [True,False]:
                        result,path=self.driver(flavor,[main,library],['-Wl,--fatal-warnings'],reference=reference,warm=not reference)
                        valid=pic or flavor=='bald';self.assertEqual(result.returncode==0,valid,(mode,pic,flavor,result.stderr))
                        if valid:
                            self.assertNotIn(b'warning:',result.stderr);self.runtime(path,b'5 1\n' if pic else b'5 0\n')
                            self.assertTrue(any(kind==22 for name,off,kind,sym in relocations(path)))
                            self.assertEqual(dynamic_symbols(path)['pf'][0]!=0,not pic)
                        else:self.assertIn(b'pf',result.stderr)
            # Calls alone need ordinary PLT entries and remain legal in LLD.
            main=self.compile('call-only','#include <stdio.h>\nint pf(void);int main(){printf("%d\\n",pf());}',[mode,'-fno-pie'])
            for flavor in ['bald','ld.lld']:
                for reference in [True,False]:
                    result,path=self.driver(flavor,[main,library],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr);self.runtime(path,b'5\n')
                    self.assertEqual(dynamic_symbols(path)['pf'][0],0)

    def test_f1274_big_endian_backend_metadata_and_lld_refusal(self):
        for case in ['copy','function']:
            name='pv' if case=='copy' else 'pf'
            libsource=('.data\n.globl pv\n.protected pv\n.type pv,%object\n.size pv,16\npv:.word 7,0,0,0\n' if case=='copy' else
                       '.syntax unified\n.arm\n.text\n.globl pf\n.protected pf\n.type pf,%function\npf:mov r0,#5\n bx lr\n')
            library=self.obj('be-library',libsource,target='armeb-linux-gnueabihf')
            lib=self.root/'be-library.so';self.checked(['arm-linux-gnueabihf-ld','-EB','--be8','-shared',library,'-o',lib])
            main=self.obj('be-main','.syntax unified\n.arch armv7-a\n.arm\n.text\n.globl _start\n_start:movw r0,:lower16:'+name+'\n movt r0,:upper16:'+name+'\n bx lr\n',target='armeb-linux-gnueabihf')
            reference=self.root/'be-reference';oracle=self.tool(['arm-linux-gnueabihf-ld','-EB','--be8',main,lib,'-o',reference]);self.assertEqual(oracle.returncode,0,oracle.stderr)
            for flavor in ['bald','ld.lld']:
                result,path=self.link(flavor,[main,lib],['-EB','--be8','-m','armelfb_linux_eabi'],warm=True)
                self.assertEqual(result.returncode==0,flavor=='bald',(case,flavor,result.stderr))
                if flavor=='bald':
                    self.assertEqual(elf(path)['endian'],'>')
                    self.assertEqual([r[2] for r in relocations(path)],[r[2] for r in relocations(reference)])
                    self.assertTrue(any(r[2]==(20 if case=='copy' else 22) for r in relocations(path)))
                    if case=='function':self.assertGreater(dynamic_symbols(path)['pf'][0],0)
                else:self.assertIn(name.encode(),result.stderr)


if __name__=='__main__':unittest.main(verbosity=2)
