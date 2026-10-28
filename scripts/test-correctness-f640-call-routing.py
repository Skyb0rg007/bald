#!/usr/bin/env python3
"""Noncanonical import values stay zero while branch operands use their PLT."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary=Path(sys.argv.pop(1)).resolve()


def signed(value,bits):
    return value-(1<<bits) if value&(1<<(bits-1)) else value


class ImportCalls(Audit):
    def test_shared_tail_calls_use_plt_with_zero_debug_value(self):
        for target,branch in [('x86_64','jmp u'),('aarch64','b u'),('riscv64','tail u'),('loongarch64','b u')]:
            obj=self.obj('call-'+target,'.text\n.globl h\nh: '+branch+'\n.section .debug_info,"",@progbits\n.quad u\n',target+'-linux-gnu')
            for reference in [True,False]:
                r,p=self.link('ld.lld',[obj],['-shared','--no-relax'],reference=reference)
                self.assertEqual(r.returncode,0,r.stderr)
                image=elf(p); text=image['sections']['.text']; pc=text[0][3]; data=text[1]
                self.assertEqual(image['sections']['.debug_info'][1],bytes(8))
                instruction=struct.unpack_from('<I',data)[0]
                if target=='x86_64': address=pc+5+struct.unpack_from('<i',data,1)[0]
                elif target=='aarch64':address=pc+(signed(instruction&0x3ffffff,26)<<2)
                elif target=='riscv64':
                    low=struct.unpack_from('<I',data,4)[0]>>20
                    address=pc+signed(instruction&0xfffff000,32)+signed(low,12)
                else:
                    immediate=((instruction&0x3ff)<<16)|((instruction>>10)&0xffff)
                    address=pc+(signed(immediate,26)<<2)
                plt=image['sections']['.plt'][0]
                self.assertTrue(plt[3]<=address<plt[3]+plt[5],(target,reference,hex(address),plt))

    def test_other_architectures_import_calls_keep_separate_plt_addresses(self):
        cases=[('armv7a','bl u',4),('i386','call u@PLT',4),
               ('powerpc64le','.abiversion 2\nbl u\nnop',8),
               ('powerpc64','.abiversion 2\nbl u\nnop',8),
               ('s390x','brasl %r14,u@PLT',8),('sparc64','call u\nnop',8)]
        for target,code,width in cases:
            obj=self.obj('call-'+target,'.text\n.globl h\nh: '+code+'\n.section .debug_info,""\n'+('.long u' if width==4 else '.quad u')+'\n',target+'-linux-gnu')
            for reference in [True,False]:
                result,path=self.link('ld.lld',[obj],['-shared'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                image=elf(path);row,data=image['sections']['.text'];pc=row[3]
                self.assertEqual(image['sections']['.debug_info'][1],bytes(width))
                order=image['endian'];instruction=struct.unpack_from(order+'I',data)[0]
                if target=='i386': address=pc+5+struct.unpack_from('<i',data,1)[0]
                elif target=='armv7a':address=pc+8+(signed(instruction&0xffffff,24)<<2)
                elif target=='s390x':address=pc+2*struct.unpack_from('>i',data,2)[0]
                elif target=='sparc64':address=pc+(signed(instruction&0x3fffffff,30)<<2)
                else:address=pc+signed(instruction&0x3fffffc,26)
                if target.startswith('powerpc64'):
                    stub=next((payload[address-section[3]:address-section[3]+4]
                        for section,payload in image['sections'].values()
                        if section[2]&4 and section[3]<=address<section[3]+section[5]),None)
                    self.assertEqual(stub,struct.pack(order+'I',0xf8410018),(target,reference,hex(address)))
                    self.assertEqual(struct.unpack_from(order+'I',data,4)[0],0xe8410018)
                else:
                    plt=image['sections']['.plt'][0]
                    self.assertTrue(plt[3]<=address<plt[3]+plt[5],(target,reference,hex(address),plt))

    def test_sparc_executable_import_calls_with_zero_debug_value(self):
        provider=self.obj('sparc-provider','.globl u\n.type u,@function\nu: retl\nnop\n','sparc64-linux-gnu')
        result,library=self.link('ld.lld',[provider],['-shared'],reference=True,output='sparc-library.so')
        self.assertEqual(result.returncode,0,result.stderr)
        obj=self.obj('sparc-start','.globl _start\n_start: call u\nnop\n.section .debug_info,""\n.quad u\n','sparc64-linux-gnu')
        for pie in [False,True]:
            for flavor,reference in [('ld.lld',True),('ld.lld',False),('bald',False)]:
                result,path=self.link(flavor,[obj,library],['-pie'] if pie else [],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                image=elf(path);row,data=image['sections']['.text'];pc=row[3]
                instruction=struct.unpack_from('>I',data)[0]
                address=pc+(signed(instruction&0x3fffffff,30)<<2)
                plt=image['sections']['.plt'][0]
                self.assertTrue(plt[3]<=address<plt[3]+plt[5],(flavor,reference,pie,hex(address)))
                self.assertEqual(image['sections']['.debug_info'][1],bytes(8))

    def test_executable_address_taken_import_retains_canonical_plt(self):
        provider=self.obj('provider','.globl u\n.type u,@function\nu: ret\n')
        r,library=self.link('ld.lld',[provider],['-shared'],reference=True,output='libu.so')
        self.assertEqual(r.returncode,0,r.stderr)
        obj=self.obj('main','.globl _start\n_start: lea u(%rip),%rax\nret\n.data\n.quad u\n')
        for reference in [True,False]:
            r,p=self.link('ld.lld',[obj,library],['-no-pie'],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)
            image=elf(p)
            symbols=image['sections']['.dynsym'][1]; strings=image['sections']['.dynstr'][1]
            values=[]
            for offset in range(0,len(symbols),24):
                name,_,_,_,value,_=struct.unpack_from('<IBBHQQ',symbols,offset)
                if strings[name:].split(b'\0',1)[0]==b'u':values.append(value)
            self.assertEqual(len(values),1)
            address=values[0]
            plt=image['sections']['.plt'][0]
            self.assertTrue(plt[3]<=address<plt[3]+plt[5],(reference,hex(address),plt))


if __name__=='__main__':unittest.main()
