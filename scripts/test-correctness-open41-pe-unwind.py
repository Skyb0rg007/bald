#!/usr/bin/env python3
"""F1279: losing i386 COMDAT locals must not adopt another function's CFI."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit
from reference_lld import reference_lld

Audit.binary=Path(sys.argv.pop(1)).resolve()
TARGET='i686-w64-mingw32'


def image(path):
    data=path.read_bytes();pe=struct.unpack_from('<I',data,60)[0]
    assert data[pe:pe+4]==b'PE\0\0'
    count=struct.unpack_from('<H',data,pe+6)[0];symbols,nsyms=struct.unpack_from('<II',data,pe+12)
    strings=symbols+nsyms*18;optional=pe+24;base=struct.unpack_from('<I',data,optional+28)[0]
    table=optional+struct.unpack_from('<H',data,pe+20)[0];sections={}
    for index in range(count):
        at=table+index*40;name=data[at:at+8].rstrip(b'\0')
        if name.startswith(b'/'):name=data[strings+int(name[1:]):].split(b'\0',1)[0]
        size,rva,rawsize,raw=struct.unpack_from('<4I',data,at+8)
        sections[name.decode()]=(rva,data[raw:raw+min(size,rawsize)])
    records=[]
    if '.reloc' in sections:
        _,payload=sections['.reloc'];at=0
        while at+8<=len(payload):
            page,size=struct.unpack_from('<II',payload,at)
            if size==0:break
            assert size>=8 and size%2==0 and at+size<=len(payload)
            records.extend((page+(word&4095),word>>12) for word, in struct.iter_unpack('<H',payload[at+8:at+size]) if word>>12)
            at+=size
    return base,sections,records


class DiscardedUnwind(Audit):
    def object(self,name,source):return self.obj(name,source,target=TARGET)

    def winner(self,byte='0x90'):
        return self.object('winner','.section .text$cf,"xr",discard,_cf\n.globl _cf\n_cf:.fill 32,1,'+byte+'\nret\n.text\n.globl start,_start\nstart:\n_start:ret\n')

    def loser(self,name,holder,fields):
        return self.object(name,'.section .text$cf,"xr",discard,_cf\n.Lbegin:\n.globl _cf\n_cf:.fill 5,1,0xcc\n.def localinner; .scl 3; .type 0; .endef\nlocalinner:ret\n'+holder+'\n'+fields+'\n')

    def driver(self,flavor,reference=False):
        directory=self.root/(('reference-' if reference else 'candidate-')+flavor);directory.mkdir(exist_ok=True)
        name='ld' if flavor=='gnu' else 'ld.lld';path=directory/name
        if not path.exists():path.symlink_to('/usr/bin/i686-w64-mingw32-ld' if reference and flavor=='gnu' else reference_lld('ld.lld') if reference else self.binary)
        return path

    def pe_link(self,flavor,objects,reference=False,warm=False,output='program.exe',fresh_cache=False,strip_debug=False):
        path=self.root/output
        command=[self.driver(flavor,reference),'-m','i386pe','-e','start','--subsystem','console','--image-base','0x400000','--no-insert-timestamp']
        if strip_debug:command+=['--strip-debug']
        if not reference:
            command+=['--no-fork','--threads=1']
            if warm:command+=['--incremental','--stats']
        full_command=[*command,*objects,'-o',path]
        if fresh_cache:
            index=getattr(self,'fresh_index',0);self.fresh_index=index+1
            cache=self.root/('empty-cache-'+flavor+'-'+str(index));self.assertFalse(cache.exists())
            result=subprocess.run(list(map(str,full_command)),cwd=self.root,env=dict(os.environ,BALD_CACHE=str(cache)),capture_output=True,timeout=90)
        else:result=self.tool(full_command,cache=warm)
        self.assertEqual(result.returncode,0,result.stderr);return path,result

    def inspect(self,path,section,flavor,addend=7):
        base,sections,records=image(path);key=section if section in sections else section[:8]
        rva,payload=sections[key];words=struct.unpack_from('<5I',payload)
        self.assertEqual(words[:3],(0,0,0 if flavor=='gnu' else addend))
        self.assertEqual(words[4],words[3]+7);self.assertGreaterEqual(words[3],base+sections['.text'][0]);self.assertLess(words[3],base+sections['.text'][0]+len(sections['.text'][1]))
        dead=[kind for site,kind in records if rva<=site<rva+12]
        self.assertEqual(dead,[3,3,3] if flavor=='gnu' and section not in ['.eh_frame','.debug_info'] else [])

    def test_f1279_holder_sections_match_gnu_lld_without_local_offset_leaks(self):
        winner=self.winner();fields='.long .Lbegin\n.long localinner\n.long .Lbegin+7\n.long _cf\n.long _cf+7'
        for name,holder,section in [('rdata','.section .rdata,"dr"','.rdata'),('data','.data','.data'),('eh','.section .eh_frame,"dr"','.eh_frame'),('debug','.section .debug_info,"dr"','.debug_info'),('independent','.section .rdata$holder,"dr",discard,_holder\n.globl _holder\n_holder:','.rdata')]:
            loser=self.loser('loser-'+name,holder,fields)
            for flavor in ['gnu','lld']:
                for reference in [True,False]:
                    path,_=self.pe_link(flavor,[winner,loser],reference=reference,warm=not reference)
                    self.inspect(path,section,flavor)

    def test_f1279_all_i386_fields_and_nonmingw_discard_diagnostics(self):
        winner=self.winner();loser=self.loser('kinds','.section .rdata,"dr"','.long .Lbegin+7\n.long localinner+3\n.rva .Lbegin+7\n.long .Lbegin-.\n.secidx .Lbegin\n.secrel32 .Lbegin+7\n.long _cf')
        for flavor in ['gnu','lld']:
            for reference in [True,False]:
                path,_=self.pe_link(flavor,[winner,loser],reference=reference)
                base,sections,records=image(path);rva,payload=sections['.rdata']
                self.assertEqual(struct.unpack_from('<4IHI',payload),(0,0,0,0,0,0) if flavor=='gnu' else (7,3,7,4,0,7))
                self.assertGreater(struct.unpack_from('<I',payload,22)[0],base)
                local=[(site-rva,kind) for site,kind in records if rva<=site<rva+26]
                self.assertEqual(local,[(0,3),(4,3),(16,2),(18,3),(22,3)] if flavor=='gnu' else [(22,3)])
        # The ordinary MSVC driver keeps F1166's strict discarded-local policy.
        for reference in [True,False]:
            driver=reference_lld('lld-link') if reference else self.root/'lld-link'
            result=self.tool([driver,'/machine:x86','/entry:start','/subsystem:console','/safeseh:no','/out:'+str(self.root/'strict.exe'),winner,loser])
            self.assertNotEqual(result.returncode,0,result.stderr);self.assertIn(b'discarded',result.stderr)
        # Legitimate absolute zero still applies A and ordinary image-base rules.
        absolute=self.object('absolute','.text\n.globl _start\n_start:ret\n.def abszero; .scl 3; .type 0; .endef\n.set abszero,0\n.section .rdata,"dr"\n.long abszero+7\n')
        for flavor in ['gnu','lld']:
            path,_=self.pe_link(flavor,[absolute]);self.assertEqual(struct.unpack_from('<I',image(path)[1]['.rdata'][1])[0],7)

    def test_f1279_retained_edit_and_fresh_link_preserve_ignored_edges(self):
        winner=self.winner();loser=self.loser('retained','.section .rdata,"dr"','.long .Lbegin\n.long localinner\n.long .Lbegin+7\n.long _cf\n.long _cf+7')
        for flavor in ['gnu','lld']:
            path,_=self.pe_link(flavor,[winner,loser],warm=True,strip_debug=True);self.inspect(path,'.rdata',flavor);before=path.read_bytes()
            path,result=self.pe_link(flavor,[winner,loser],warm=True,strip_debug=True);self.inspect(path,'.rdata',flavor);self.assertEqual(before,path.read_bytes())
            self.assertIn(b'null-link',result.stderr)
            winner=self.winner('0x91')
            path,_=self.pe_link(flavor,[winner,loser],warm=True,strip_debug=True);self.inspect(path,'.rdata',flavor)
            # Strip the default LLD CodeView record explicitly in this data-only
            # control. Default unstripped EH/debug and full C++ outputs are
            # checked above/below; F645 separately checks GUID policy. Keep
            # identical reserved geometry and force an independent empty cache.
            edited=path.read_bytes()
            fresh,_=self.pe_link(flavor,[winner,loser],warm=True,fresh_cache=True,strip_debug=True);self.assertEqual(edited,fresh.read_bytes())
            self.pe_link(flavor,[winner,loser],warm=True,strip_debug=True)
            # Editing the ignored source field must replan rather than replay
            # a winning twin from stale ordinary relocation patch state.
            for addend in [9,7]:
                loser=self.loser('retained','.section .rdata,"dr"',f'.long .Lbegin\n.long localinner\n.long .Lbegin+{addend}\n.long _cf\n.long _cf+7')
                path,result=self.pe_link(flavor,[winner,loser],warm=True,strip_debug=True)
                self.assertNotIn(b'null-link:',result.stderr);self.inspect(path,'.rdata',flavor,addend)
                edited=path.read_bytes()
                fresh,_=self.pe_link(flavor,[winner,loser],warm=True,strip_debug=True,fresh_cache=True)
                self.assertEqual(edited,fresh.read_bytes())
            self.winner('0x90')

    def test_f1279_cpp_mixed_optimization_exceptions_destroy_all_guards(self):
        (self.root/'h.h').write_text('struct E{int v;};struct G{int*p;~G(){++*p;}};__attribute__((noinline)) void thrower(int);inline __attribute__((noinline)) int mid(int x,int*c){G g{c};volatile char b[64];b[x&63]=1;thrower(x);return b[3]+x;}int use1(int,int*);')
        (self.root/'a.cc').write_text('#include "h.h"\nint use1(int x,int*c){return mid(x,c)*2;}')
        (self.root/'b.cc').write_text('#include "h.h"\n#include <cstdio>\nvoid thrower(int x){if(x>1)throw E{x};}int use2(int x,int*c){return mid(x,c)*3;}int main(int c,char**){int n=0;for(int i=0;i<3;i++){try{use2(c+1,&n);}catch(E&e){printf("caught2 %d\\n",e.v);}try{use1(c+2,&n);}catch(E&e){printf("caught1 %d\\n",e.v);}}printf("dtors %d\\n",n);}')
        cc=['clang++','--target='+TARGET]
        for name,flags in [('a',['-O0']),('b',['-O2','-fomit-frame-pointer'])]:self.checked([*cc,*flags,'-c',name+'.cc','-o',name+'.o'])
        wine_env=dict(os.environ,WINEPREFIX=os.environ.get('BALD_WINE32_PREFIX','/tmp/bald-open41-f1279-wine32'),WINEARCH='win32',WINEDEBUG='-all',WINEPATH='/usr/lib/gcc/i686-w64-mingw32/13-win32',WINEDLLOVERRIDES='mscoree,mshtml=;winedbg.exe=d')
        expected=b'caught2 2\r\ncaught1 3\r\n'*3+b'dtors 6\r\n'
        for flavor in ['gnu','lld']:
            for reference in [True,False]:
                for order in [['a.o','b.o'],['b.o','a.o']]:
                    path=self.root/'cpp.exe';driver=self.driver(flavor,reference)
                    command=[*cc,*( ['-fuse-ld=lld','-B'+str(driver.parent)+'/'] if flavor=='lld' else ['--ld-path='+str(driver)]),*order,'-o',path]
                    result=self.tool(command);self.assertEqual(result.returncode,0,result.stderr)
                    run=subprocess.run(['wine',str(path)],cwd=self.root,env=wine_env,capture_output=True,timeout=45)
                    self.assertEqual((run.returncode,run.stdout),(0,expected),(flavor,reference,order,run.stderr))


if __name__=='__main__':unittest.main(verbosity=2)
