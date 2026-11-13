#!/usr/bin/env python3
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""F153: empty ELF string tables and independent bounds mutations."""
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

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('ld.lld'))

@unittest.skipUnless(sys.platform=='linux' and platform.machine()=='x86_64', 'requires x86-64 Linux toolchains')
class Strings(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix='bald-f153-')
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        for name in ['ld', 'ld.lld']:
            (self.root/name).symlink_to(BALD)

    def run_tool(self, args, ok=True):
        r = subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,
                           env=dict(os.environ,BALD_CACHE='0'),timeout=45)
        if ok: self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        return r

    def execute(self,path):
        elf=Elf(path)
        if elf.wide:return self.run_tool([path],False).returncode
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_INTR
        from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ESP
        vm=Uc(UC_ARCH_X86,UC_MODE_32);pages=set()
        for kind,_,off,addr,_,filesz,memsz,_ in elf.segments:
            if kind!=1:continue
            for page in range(addr&~4095,(addr+memsz+4095)&~4095,4096):
                if page not in pages:vm.mem_map(page,4096);pages.add(page)
            if filesz:vm.mem_write(addr,elf.data[off:off+filesz])
        vm.mem_map(0x70000000,65536);vm.reg_write(UC_X86_REG_ESP,0x7000fff0)
        status=[]
        def interrupt(machine,number,unused):
            self.assertEqual(number,0x80);self.assertEqual(machine.reg_read(UC_X86_REG_EAX),1)
            status.append(machine.reg_read(UC_X86_REG_EBX));machine.emu_stop()
        vm.hook_add(UC_HOOK_INTR,interrupt);vm.emu_start(elf.entry,0,count=10000)
        self.assertEqual(len(status),1)
        return status[0]

    def object(self, wide):
        source = self.root/'empty.s'
        source.write_text('''.text
mov .Lpointer(%rip),%rax
mov (%rax),%edi
mov $60,%eax
syscall
.data
.Lpointer: .quad .Lvalue
.Lvalue: .long 42
.section .note.GNU-stack,"",@progbits
''' if wide else '''.text
mov .Lpointer,%eax
mov (%eax),%ebx
mov $1,%eax
int $0x80
.data
.Lpointer: .long .Lvalue
.Lvalue: .long 42
.section .note.GNU-stack,"",@progbits
''')
        obj=self.root/'empty.o'
        self.run_tool(['clang','-c',source,'-o',obj,*([] if wide else ['-m32'])])
        return obj

    def mutate(self, obj, bad=None, global_name=False):
        elf=Elf(obj); data=bytearray(elf.data)
        sym=elf.sections['.symtab']; strings=elf.headers[sym[6]]
        # Every symbol is the null symbol or an unnamed local section symbol.
        for at in range(sym[4],sym[4]+sym[5],sym[9]):
            self.assertEqual(struct.unpack_from('<I',data,at)[0],0)
        # Clang can share .strtab with section names. Give symbols a separate
        # declared empty table so section-name validity remains independent.
        payload=len(data);data.extend(b'\0following\0')
        table=len(data)
        data.extend(elf.data[elf.shoff:elf.shoff+elf.shnum*elf.shentsize])
        header=[0,3,0,0,payload,0,0,0,1,0]
        data.extend(struct.pack('<IIQQQQIIQQ' if elf.wide else '<IIIIIIIIII',*header))
        sym_index=elf.headers.index(sym)
        struct.pack_into('<I',data,table+sym_index*elf.shentsize+(40 if elf.wide else 24),elf.shnum)
        struct.pack_into('<Q' if elf.wide else '<I',data,40 if elf.wide else 32,table)
        struct.pack_into('<H',data,60 if elf.wide else 48,elf.shnum+1)
        # A valid NUL-terminated payload immediately follows the declared
        # zero-byte table. A nonzero name must never read through into it.
        if bad is not None:
            index=sym[5]//sym[9]-1 if global_name else 1
            struct.pack_into('<I',data,sym[4]+index*sym[9],bad)
            if global_name:
                data[sym[4]+index*sym[9]+(4 if elf.wide else 12)]=0x10
                struct.pack_into('<I',data,table+sym_index*elf.shentsize+(44 if elf.wide else 28),index)
        obj.write_bytes(data)

    def test_direct_archive_and_two_partial_stages_execute_nameless_relocations(self):
        for wide in [True,False]:
            obj=self.object(wide)
            emulation=[] if wide else ['-m','elf_i386']
            for reference in ['ld',LLD]:
                out=self.root/'reference-control'
                self.run_tool([reference,*emulation,'--defsym=_start=ADDR(.text)',obj,'-o',out])
                self.assertEqual(self.execute(out),42)
            self.mutate(obj)
            archive=self.root/'empty.a'; self.run_tool(['ar','rcs',archive,obj])
            self.assertNotEqual(self.run_tool([LLD,*emulation,'-r',obj,'-o',self.root/'lld-rejected'],False).returncode,0)
            for driver in ['gnu','bald-gnu','bald-lld']:
                command={'gnu':['ld'],'lld':[LLD], 'bald-gnu':[str(self.root/'ld'),'--no-fork'],
                         'bald-lld':[str(self.root/'ld.lld'),'--no-fork']}[driver]
                emulation=[] if wide else ['-m','elf_i386']
                for archived in [False,True]:
                    original=[str(obj)] if not archived else ['--whole-archive',str(archive),'--no-whole-archive']
                    for stages in [0,1,2]:
                        inputs=original
                        for stage in range(stages):
                            out=self.root/f'partial-{stage}.o'
                            self.run_tool([*command,*emulation,'-r',*inputs,'-o',out])
                            # The second stage cannot use the same input/output path.
                            copy=self.root/f'input-{stage}.o';copy.write_bytes(out.read_bytes());inputs=[str(copy)]
                        out=self.root/'image'
                        self.run_tool([*command,*emulation,'--defsym=_start=ADDR(.text)',*inputs,'-o',out])
                        self.assertEqual(self.execute(out),42,(wide,driver,archived,stages))

    def test_invalid_nonzero_names_reject_full_and_archive_summary_routes(self):
        for wide in [True,False]:
            for bad in [1,2,0xffffffff]:
                obj=self.object(wide); self.mutate(obj,bad)
                archive=self.root/'bad.a'; archive.unlink(missing_ok=True)
                self.run_tool(['ar','rcS',archive,obj])
                for inputs in [[obj],['--whole-archive',archive]]:
                    for binary in [self.root/'ld',self.root/'ld.lld']:
                        out=self.root/'preserved';out.write_bytes(b'previous output')
                        r=self.run_tool([binary,'--no-fork','-r',*inputs,'-o',out],False)
                        self.assertNotEqual(r.returncode,0,(wide,bad,inputs))
                        if binary.name == 'ld':
                            self.assertFalse(out.exists())
                        else:
                            self.assertEqual(out.read_bytes(),b'previous output')
                        self.assertIn(b'string table',r.stderr)

    def test_archive_summary_rejects_invalid_global_names_without_following_payload(self):
        for wide in [True,False]:
            for bad in [1,2,0xffffffff]:
                obj=self.object(wide);self.mutate(obj,bad,global_name=True)
                archive=self.root/'summary.a';archive.unlink(missing_ok=True)
                self.run_tool(['ar','rcS',archive,obj])
                # Missing and empty indexes have earlier GNU diagnostic/skip
                # paths. Give summary probing a valid index entry pointing at
                # this member; the index's own name is independent of the
                # member's deliberately empty symbol string table.
                contents=archive.read_bytes()
                self.assertEqual(contents[:8],b'!<arch>\n')
                name=b'following\0'
                size=8+len(name)
                member=8+60+size+(size&1)
                body=struct.pack('>II',1,member)+name
                index=(b'/'.ljust(16)+b'0'.ljust(12)+b'0'.ljust(6)+
                       b'0'.ljust(6)+b'0'.ljust(8)+str(size).encode().ljust(10)+b'`\n'+
                       body+(b'\n' if size&1 else b''))
                archive.write_bytes(contents[:8]+index+contents[8:])
                self.assertEqual(archive.read_bytes()[member:member+60],contents[8:68])
                for binary in [self.root/'ld',self.root/'ld.lld']:
                    r=self.run_tool([binary,'--no-fork','-r','--start-group',archive,'--end-group','-o',self.root/'partial'],False)
                    self.assertNotEqual(r.returncode,0,r.stderr.decode(errors='replace'))
                    self.assertIn(b'string table',r.stderr)

    def test_dso_empty_dynstr_and_invalid_global_offsets(self):
        obj=self.root/'dso.o';source=self.root/'dso.s'
        source.write_text('.text\n.globl exported\nexported: ret\n')
        self.run_tool(['clang','-c',source,'-o',obj])
        for wide in [True,False]:
            if not wide:self.run_tool(['clang','-m32','-c',source,'-o',obj])
            dso=self.root/'libempty.so'
            self.run_tool([LLD,*([] if wide else ['-m','elf_i386']),'-shared',obj,'-o',dso])
            elf=Elf(dso);sym=elf.sections['.dynsym'];data=bytearray(elf.data)
            struct.pack_into('<Q' if wide else '<I',data,elf.shoff+sym[6]*elf.shentsize+(32 if wide else 20),0)
            for at in range(sym[4],sym[4]+sym[5],sym[9]):struct.pack_into('<I',data,at,0)
            for bad in [0,1,2,0xffffffff]:
                changed=bytearray(data);struct.pack_into('<I',changed,sym[4]+sym[9],bad);dso.write_bytes(changed)
                for binary in [self.root/'ld',self.root/'ld.lld']:
                    out=self.root/'consumer.so'
                    r=self.run_tool([binary,'--no-fork','-shared',dso,'-o',out],False)
                    self.assertEqual(r.returncode==0,bad==0,r.stderr.decode(errors='replace'))

if __name__=='__main__':unittest.main()
