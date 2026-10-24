#!/usr/bin/env python3
"""F140-F144: declared name bounds, target metadata and selection matrices.

Uses the existing raw-object and independent PE reader fixture infrastructure.
"""
import runpy
from pathlib import Path
import struct
import sys
import subprocess
import unittest

binary = str(Path(sys.argv[1]).resolve())
raw = runpy.run_path(str(Path(__file__).with_name('test-pe-coff-symbol-audit.py')))
sys.argv.insert(1, binary)
compiled = runpy.run_path(str(Path(__file__).with_name('test-pe-coff-audit.py')))

class Boundaries(raw['CoffSymbols']):
    def test_f140_declared_name_bounds(self):
        for big in (False, True):
            for size in range(9):
                for offset in range(10):
                    with self.subTest(big=big,size=size,offset=offset):
                        header = bytearray(56 if big else 20)
                        if big:
                            struct.pack_into('<HHHH',header,0,0,0xffff,2,0x8664)
                            header[12:28]=bytes.fromhex('c7a1bad1eebaa94baf20faf66aa4dcb8')
                            struct.pack_into('<II',header,48,56,1)
                        else:
                            struct.pack_into('<HHIII',header,0,0x8664,0,0,20,1)
                        symbol=struct.pack('<III',0,offset,0)
                        symbol += struct.pack('<iHBB',-1,0,2,0) if big else struct.pack('<hHBB',-1,0,2,0)
                        # Following valid bytes cannot legitimize an out-of-table name.
                        data=header+symbol+struct.pack('<I',size)+b'ab\0z\0outside\0'
                        obj=self.directory/'mutation.obj';obj.write_bytes(data)
                        valid=size>=7 and 4<=offset<size and offset<=8 and b'\0' in data[len(header)+len(symbol)+offset:len(header)+len(symbol)+size]
                        # Offsets 0-3 point into the length field, never names.
                        if valid:self.link([self.entry,obj])
                        else:
                            output=self.directory/'bald.exe';output.write_bytes(b'previous')
                            self.link([self.entry,obj],success=False)
                            self.assertEqual(output.read_bytes(),b'previous')
                        name=b'mutation.obj/'
                        ar=b'!<arch>\n'+name.ljust(16)+b'0'.ljust(12)+b'0'.ljust(6)+b'0'.ljust(6)+b'100644'.ljust(8)+str(len(data)).encode().ljust(10)+b'`\n'+data
                        if len(data)%2:ar+=b'\n'
                        archive=self.directory/'mutation.lib';archive.write_bytes(ar)
                        self.link([self.entry],['/wholearchive:'+str(archive)],success=valid)

    def test_f142_selection_winner_matrix(self):
        for selection in (1,2,3,4,6):
            for bodies in ((b'\x11',b'\x11'),(b'\x11',b'\x22'),(b'\x11',b'\x22\x22')):
                for reverse in (False,True):
                    inputs=[]
                    for i,body in enumerate(bodies):
                        aux=bytearray(18);struct.pack_into('<I',aux,0,len(body));aux[14]=selection
                        inputs.append(self.object(str(i),[('.data',body,raw['DATA']|0x1000,[])],
                                                  [('.data',0,1,3,aux),('winner',0,1,2)]))
                    if reverse:inputs.reverse()
                    success=selection!=1 and (selection not in (3,4) or len(bodies[0])==len(bodies[1])) and (selection!=4 or bodies[0]==bodies[1])
                    with self.subTest(selection=selection,bodies=bodies,reverse=reverse):
                        for reference in (False,True):
                            image=self.link([self.entry,self.reference('winner'),*inputs],['/incremental'],reference=reference,success=success,cache=True)
                            if success:
                                ordered=bodies[::-1] if reverse else bodies
                                expected=max(ordered,key=len) if selection==6 else ordered[0]
                                rva,body=image.sections['.data'];offset=image.pointer()-image.base-rva
                                self.assertEqual(body[offset:offset+len(expected)],expected)

    def test_f142_exact_match_relocation_policy(self):
        targets=self.object('targets',[('.data',b'AB',raw['DATA'],[])],[('a',0,1,2),('b',1,1,2)])
        inputs=[]
        for i,target in enumerate(('a','b')):
            aux=bytearray(18);struct.pack_into('<I',aux,0,8);aux[14]=4
            inputs.append(self.object('exact'+str(i),[('.rdata',bytes(8),raw['READ']|0x1000,[(0,3,1)])],
                                      [('.rdata',0,1,3,aux),('pointer',0,1,2),(target,0,0,2)]))
        for order in (inputs,inputs[::-1]):
            for reference in (False,True):
                # COFF EXACT_MATCH checks contribution bytes, not relocation identity.
                image=self.link([self.entry,targets,*order],reference=reference)
                address=image.pointer()-image.base-image.sections['.data'][0]
                self.assertEqual(address,0 if order==inputs else 1)

    def test_f144_mismatch_demand_scope(self):
        for values in (('one','one'),('one','two'),('a b=c','a b=c'),('a b=c','a b=d')):
            for reverse in (False,True):
                objects=[self.object('d'+str(i),[('.drectve',f' /FAILIFMISMATCH:"key={value}"'.encode(),0x100a00,[])]) for i,value in enumerate(values)]
                if reverse:objects.reverse()
                for reference in (False,True):
                    self.link([self.entry,*objects],reference=reference,success=values[0]==values[1])
                    self.link([self.entry,objects[1]],['/FAILIFMISMATCH:key='+values[int(reverse)]],reference=reference,success=values[0]==values[1])
                archive=self.directory/'directives.lib'
                archive.unlink(missing_ok=True)
                subprocess.run(['llvm-ar','rcs',str(archive),str(objects[1])],check=True,capture_output=True)
                for reference in (False,True):
                    self.link([self.entry,objects[0],archive],reference=reference)
                    self.link([self.entry,objects[0],archive],['/wholearchive:'+str(archive)],reference=reference,success=values[0]==values[1])

class Metadata(compiled['Linking']):
    def test_f141_record_width_order(self):
        for arch,width in (('i686',4),('x86_64',12),('aarch64',8)):
            for suffix in ('','$A'):
                payload=b''.join(struct.pack('<I',key)+bytes([key])*(width-4) for key in (9,1,5))
                obj=self.entry(arch,f'.section .pdata{suffix},"dr"\n.byte '+','.join(map(str,payload))+'\n')
                for linker in (binary,compiled['reference_lld']('lld-link')):
                    image,_=self.link('records',[obj],'/incremental',binary=linker)
                    actual=image.section(b'.pdata')
                    expected=payload if arch=='i686' else b''.join(payload[i*width:(i+1)*width] for i in (1,2,0))
                    self.assertEqual(actual[:len(expected)],expected)
                    self.assertEqual(struct.unpack_from('<II',image.data,image.directories+24)[1],len(payload))

    def test_f141_compiler_unwind_associations(self):
        for arch in ('x86_64','aarch64'):
            source=''
            for name,section in (('entry','B'),('second','A')):
                source+=f'.section .text${section},"xr"\n.globl {name}\n.seh_proc {name}\n{name}:\n'
                if arch=='x86_64':source+='push %rbp\n.seh_pushreg %rbp\n.seh_endprologue\npop %rbp\nret\n'
                else:source+='.seh_endprologue\nret\n'
                source+='.seh_endproc\n'
            obj=self.cc('unwind',source,arch)
            for linker in (binary,compiled['reference_lld']('lld-link')):
                image,_=self.link('unwind',[obj],'/opt:noref',binary=linker)
                records=image.section(b'.pdata');width=12 if arch=='x86_64' else 8
                self.assertEqual(len(records),width*2)
                starts=[]
                for at in range(0,len(records),width):
                    start=struct.unpack_from('<I',records,at)[0];starts.append(start)
                    text=image.sections[b'.text'];self.assertTrue(text[0]<=start<text[0]+text[2])
                    if arch=='x86_64':
                        end,unwind=struct.unpack_from('<II',records,at+4)
                        self.assertTrue(start<end<=text[0]+text[2])
                    else:unwind=struct.unpack_from('<I',records,at+4)[0]
                    if arch=='x86_64' or unwind&3==0:
                        self.assertTrue(any(name in (b'.rdata',b'.xdata') and sec[0]<=unwind<sec[0]+sec[2] for name,sec in image.sections.items()),image.sections)
                self.assertEqual(starts,sorted(starts))

    def test_f143_every_directory_truncation(self):
        for arch,size in (('i686',24),('x86_64',40),('aarch64',40)):
            for length in range(size+1):
                tls='__tls_used' if arch=='i686' else '_tls_used'
                obj=self.entry(arch,f'.section .rdata$A,"dr"\n.globl {tls}\n{tls}:\n.space {length}\n.section .rdata$B,"dr"\n.space 64,0x77\n')
                out=self.directory/'truncated.exe';out.write_bytes(b'previous')
                result=self.link('truncated',[obj],success=length==size)
                if length<size:
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn('TLS directory',result.stderr)
                    self.assertEqual(out.read_bytes(),b'previous')

    def test_f143_complete_directory_and_callbacks(self):
        for arch,width in (('i686',4),('x86_64',8),('aarch64',8)):
            tls='__tls_used' if width==4 else '_tls_used'
            entry='_entry' if width==4 else 'entry'
            pointer='.long' if width==4 else '.quad'
            for empty in (False,True):
                extra=f'.section .rdata$T,"dr"\n.globl {tls}\n{tls}:\n{pointer} begin,end,index,callbacks\n.long 0,0\n'
                extra+=f'.section .data,"dw"\nindex:.long 0\n.section .rdata$C,"dr"\ncallbacks:{pointer} {entry},0\n'
                extra+='.section .tls$A,"dw"\n.byte 99\nbegin:\n'+('' if empty else '.byte 42,43\n')+'end:\n'
                obj=self.entry(arch,extra)
                for linker in (binary,compiled['reference_lld']('lld-link')):
                    image,_=self.link('tls-valid',[obj],binary=linker)
                    rva,size=struct.unpack_from('<II',image.data,image.directories+72)
                    self.assertEqual(size,24 if width==4 else 40)
                    at=image.at(rva);fmt='<IIII' if width==4 else '<QQQQ'
                    start,end,index,callbacks=struct.unpack_from(fmt,image.data,at)
                    self.assertEqual(end-start,0 if empty else 2)
                    if not empty:self.assertEqual(image.data[image.at(start-image.base):image.at(start-image.base)+2],bytes([42,43]))
                    self.assertEqual(int.from_bytes(image.data[image.at(index-image.base):image.at(index-image.base)+4],'little'),0)
                    at=image.at(callbacks-image.base)
                    pointers=struct.unpack_from('<II' if width==4 else '<QQ',image.data,at)
                    self.assertEqual(pointers,(image.base+image.entry,0))

if __name__=='__main__':unittest.main()
