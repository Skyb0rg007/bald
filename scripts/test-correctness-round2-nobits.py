#!/usr/bin/env python3
"""NOLOAD/TYPE=NOBITS dynamic streams, with sentinels after omitted payloads."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1) if len(sys.argv)>1 else 'target/release/bald').resolve()
ENV={**os.environ,'BALD_CACHE':'off'}
SENTINEL=bytes.fromhex('a1b2c3d4e5f60123456789abcdef0135')

class NobitsStreams(unittest.TestCase):
    def tool(self,args,cwd):
        p=subprocess.run(list(map(str,args)),cwd=cwd,env=ENV,capture_output=True,text=True,timeout=30)
        self.assertEqual(p.returncode,0,f'{args}\n{p.stderr}')
        self.assertNotIn('panicked',p.stderr)
        return p.stdout

    def sections(self,path):
        data=path.read_bytes();wide=data[4]==2;order='<' if data[5]==1 else '>'
        off=struct.unpack_from(order+('Q' if wide else 'I'),data,40 if wide else 32)[0]
        size,count,names=struct.unpack_from(order+'HHH',data,58 if wide else 46)
        headers=[struct.unpack_from(order+('IIQQQQIIQQ' if wide else 'IIIIIIIIII'),data,off+i*size) for i in range(count)]
        strings=data[headers[names][4]:headers[names][4]+headers[names][5]]
        return {strings[h[0]:].split(b'\0',1)[0].decode():{'type':h[1],'addr':h[3],'size':h[5], 'bytes':b'' if h[1]==8 else data[h[4]:h[4]+h[5]]} for h in headers}

    def test_original_end_of_file_crash_witness(self):
        with tempfile.TemporaryDirectory(prefix='bald-nobits-eof-') as temp:
            d=Path(temp)
            for mode in ['ld','ld.lld']:(d/mode).symlink_to(BINARY)
            (d/'main.s').write_text('.text\n.globl entry\nentry: call bar@PLT\nret\n')
            (d/'def.s').write_text('.text\n.globl bar\n.type bar,@function\nbar: ret\n')
            for name in ['main','def']:self.tool(['llvm-mc','-triple=x86_64','-filetype=obj',d/(name+'.s'),'-o',d/(name+'.o')],d)
            self.tool([reference_lld('ld.lld'),'-shared',d/'def.o','-o',d/'libbar.so'],d)
            for qualifier in ['NOLOAD','TYPE=SHT_NOBITS']:
                (d/'script.ld').write_text(f'SECTIONS {{ .got.plt ({qualifier}) : {{ *(.got.plt) }} }}\n')
                for linker in [d/'ld',d/'ld.lld',reference_lld('ld.lld')]:
                    self.tool([linker,'-shared',d/'main.o',d/'libbar.so','-T',d/'script.ld','-o',d/'out'],d)
                    self.assertEqual(self.sections(d/'out')['.got.plt']['type'],8)

    def test_all_original_dynamic_streams_on_little_and_big_endian_targets(self):
        forms=[('x86_64','movq bar@GOTPCREL(%rip),%rax\ncall bar@PLT\nret\n','.quad',False),('i386','movl bar@GOT(%ebx),%eax\ncall bar@PLT\nret\n','.long',False),
            ('aarch64','bl bar\nret\n','.xword',False),('aarch64_be','bl bar\nret\n','.xword',False),
            ('armv7a','bl bar\nbx lr\n','.word',False),('armebv7a','bl bar\nbx lr\n','.word',False),
            ('riscv64','call bar\nret\n','.quad',False),('riscv32','call bar\nret\n','.word',False),
            ('powerpc64le','bl bar\nnop\nblr\n','.quad',True),('powerpc64','bl bar\nnop\nblr\n','.quad',True),
            ('powerpc','bl bar\nblr\n','.long',False),('s390x','brasl %r14,bar@PLT\nbr %r14\n','.quad',False),
            ('sparcv9','call bar\nnop\nretl\nnop\n','.xword',False),('loongarch64','bl bar\njr $ra\n','.quad',False)]
        with tempfile.TemporaryDirectory(prefix='bald-round2-nobits-') as temp:
            d=Path(temp)
            for mode in ['ld','ld.lld']:(d/mode).symlink_to(BINARY)
            cases=0
            for triple,body,word,ppc64 in forms:
                with self.subTest(target=triple):
                    prefix='.abiversion 2\n' if ppc64 else ''
                    section_type='%' if triple.startswith(('arm','aarch64')) else '@'
                    source=prefix+'.text\n.globl entry\nentry:\n'+body+'\n.data\n'+('.long 1\n' if triple=='sparcv9' else word+' bar\n')
                    source+=f'.section .sentinel,"a",{section_type}progbits\n.byte '+','.join(map(str,SENTINEL))+'\n'
                    (d/'use.s').write_text(source)
                    (d/'def.s').write_text(prefix+'.text\n.globl bar\n.type bar,'+section_type+'function\nbar: .long 0\n')
                    for name in ['use','def']:self.tool(['llvm-mc','-triple='+triple,*(['--position-independent'] if triple=='sparcv9' else []),'-filetype=obj',d/(name+'.s'),'-o',d/(name+'.o')],d)
                    self.tool([reference_lld('ld.lld'),'-shared',d/'def.o','-o',d/'libbar.so'],d)
                    rel='.rel' if triple in ['i386','armv7a','armebv7a'] else '.rela'
                    code='.glink' if triple.startswith('powerpc') else '.plt'
                    got='.plt' if triple.startswith('powerpc') else '.got.plt'
                    normal={}
                    for linker,label in [(d/'ld','gnu'),(d/'ld.lld','candidate'),(reference_lld('ld.lld'),'reference')]:
                        extra=['--be8'] if triple=='armebv7a' and label!='reference' else []
                        self.tool([linker,*extra,'-shared',d/'use.o',d/'libbar.so','-o',d/('control-'+label)],d)
                        normal[label]=self.sections(d/('control-'+label))
                    present=normal['candidate']
                    streams=list(dict.fromkeys(name for name in [code,got,'.got',rel+'.plt',rel+'.dyn','.dynamic'] if name in present))
                    for stream in streams:
                        for qualifier in ['NOLOAD','TYPE=SHT_NOBITS']:
                            (d/'script.ld').write_text(f'SECTIONS {{ {stream} ({qualifier}) : {{ *({stream}) }} .sentinel : {{ *(.sentinel) }} }}\n')
                            for linker,label in [(d/'ld','gnu'),(d/'ld.lld','candidate'),(reference_lld('ld.lld'),'reference')]:
                                output=d/('out-'+label)
                                extra=['--be8'] if triple=='armebv7a' and label!='reference' else []
                                self.tool([linker,*extra,'-shared',d/'use.o',d/'libbar.so','-T',d/'script.ld','-o',output],d)
                                sections=self.sections(output)
                                self.assertEqual(sections['.sentinel']['bytes'],SENTINEL,(triple,stream,qualifier,label))
                                if stream in sections:
                                    self.assertEqual(sections[stream]['type'],8,(triple,stream,qualifier,label))
                                    self.assertEqual(sections[stream]['bytes'],b'')
                                else:self.assertEqual(label,'reference',(triple,stream))
                                # Every other existing stream retains its file payload.
                                for name in streams:
                                    if name!=stream and name in sections and sections[name]['size']:
                                        expected=normal[label].get(name)
                                        if expected is not None:
                                            self.assertEqual(sections[name]['type'],expected['type'],(triple,stream,name,label))
                                            if name not in [got,'.got'] and any(expected['bytes']):self.assertTrue(any(sections[name]['bytes']),(triple,stream,name,label))
                                records=sections.get(rel+'.plt',{}).get('bytes',b'')
                                slots=sections.get(got)
                                if records and slots:
                                    data=output.read_bytes();order='<' if data[5]==1 else '>'
                                    offset=struct.unpack_from(order+('Q' if data[4]==2 else 'I'),records)[0]
                                    self.assertGreaterEqual(offset,slots['addr'],(triple,stream,label))
                                    self.assertLess(offset,slots['addr']+slots['size'],(triple,stream,label))
                                cases+=1
            print(f'Validated {cases} output images across {len(forms)} targets',flush=True)


if __name__=='__main__':unittest.main()
