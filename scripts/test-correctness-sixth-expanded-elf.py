#!/usr/bin/env python3
"""Independent readers and runtime/reference controls for F146–F150."""
from pathlib import Path
import struct
import sys
import unittest
from script_support import require_linux_x86_64

from correctness_audit_support import AuditBase
from correctness_elf_support import Elf
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())



class Families(AuditBase):
    def setUp(self):
        require_linux_x86_64(self)
        super().setUp()

    bald = BALD
    lld = str(reference_lld('ld.lld'))
    drivers = ['gnu', 'lld', 'bald-gnu', 'bald-lld']

    def checked(self, driver, objects, flags=(), output=None):
        if driver.startswith('bald'):
            return self.retained(driver, objects, flags, output=output)
        return self.link(driver, objects, flags, output=output)

    def execute(self, path, code=42):
        self.assertEqual(self.run_tool([path], ok=False).returncode, code)

    def test_f146_ordinary_and_comdat_groups_across_two_partial_stages(self):
        for comdat in [False, True]:
            objects = []
            for i in range(2):
                objects.append(self.source(f'g{i}.s',
                    f'.section .text.g{i},"axG",@progbits,sig'+(',comdat' if comdat else '')+'\n'
                    f'.globl f{i}\nf{i}:mov $42,%eax\nret\n'
                    f'.section .data.g{i},"awG",@progbits,sig'+(',comdat' if comdat else '')+'\n'
                    f'.long {i+1}\n'))
            start = self.source('start.s', '.text\n.globl _start\n_start:call f0\n'
                                'mov %eax,%edi\nmov $60,%eax\nsyscall\n')
            for driver in self.drivers:
                partial,_ = self.link(driver,objects,['-r'])
                for stage in range(2):
                    e = Elf(partial)
                    groups = [h for h in e.headers if h[1] == 17]
                    self.assertEqual(len(groups),1 if comdat else 2)
                    for h in groups:
                        words = struct.unpack('<'+'I'*(h[5]//4),e.section_bytes(h))
                        self.assertEqual(words[0],int(comdat))
                        self.assertTrue(all(0 < n < e.shnum for n in words[1:]))
                        self.assertEqual(len(words),3)
                        symtab = e.headers[h[6]]
                        self.assertLess(h[7],symtab[5]//symtab[9])
                    if stage == 0:
                        partial,_ = self.link(driver,[partial],['-r'])
                final,_ = self.checked(driver,[start,partial],['--gc-sections'])
                self.execute(final)

    def test_f146_bad_group_member_does_not_retain_unrelated_sections(self):
        obj = self.source('invalid-group.s',
            '.section .text.member,"axG",@progbits,sig\nret\n')
        original = obj.read_bytes()
        e = Elf(obj)
        group = next(h for h in e.headers if h[1] == 17)
        for member in [e.shnum,0xffffffff]:
            data = bytearray(original)
            struct.pack_into('<I',data,group[4]+4,member)
            obj.write_bytes(data)
            for driver in ['bald-gnu','bald-lld']:
                _,r = self.link(driver,[obj],['-r'],ok=False)
                self.assertNotEqual(r.returncode,0)
                self.assertNotIn('panicked',r.stderr)

    def test_f147_tls_extents_alignment_and_runtime_generations(self):
        # A real system loader allocates a TLS block in each pthread. Repeated
        # compilation changes all template extents, including an empty template.
        source = self.root/'tls.c'
        for initialized, count, alignment in [(7,8,16),(19,33,64),(0,1,32)]:
            source.write_text(f'''#include <pthread.h>
__thread int initialized = {initialized};
__thread char zeros[{count}] __attribute__((aligned({alignment})));
static void *worker(void *unused) {{
 if (initialized != {initialized} || zeros[{count-1}] ||
     ((unsigned long)zeros % {alignment})) return (void*)1;
 initialized=99; zeros[{count-1}]=1; return 0;
}}
int main(void) {{ pthread_t t; void *result;
 if(pthread_create(&t,0,worker,0)||pthread_join(t,&result))return 1;
 return result || initialized!={initialized} || zeros[{count-1}] ? 2:42;
}}
''')
            for driver in self.drivers:
                # GCC's CRT/libc driver invokes the selected linker through -B.
                folder = self.root/driver
                folder.mkdir(exist_ok=True)
                ld = folder/('ld.lld' if driver == 'bald-lld' else 'ld')
                if not ld.exists():
                    ld.symlink_to({'gnu':'/usr/bin/ld','lld':self.lld,
                                   'bald-gnu':self.bald,'bald-lld':self.bald}[driver])
                exe = self.root/f'tls-{driver}'
                # Explicit flavor for the second Bald personality.
                flags = ['-fuse-ld=lld'] if driver == 'bald-lld' else []
                command = ['gcc','-B'+str(folder)+'/',source,'-pthread',*flags,'-o',exe]
                self.run_tool(command, cache=driver.startswith('bald'))
                expected = exe.read_bytes()
                self.run_tool(command)
                self.assertEqual(exe.read_bytes(),expected)
                e = Elf(exe)
                tls = [p for p in e.segments if p[0] == 7]
                self.assertEqual(len(tls),1)
                _,_,off,va,_,filesz,memsz,align = tls[0]
                self.assertGreaterEqual(align,alignment)
                self.assertLessEqual(filesz,memsz)
                self.assertGreaterEqual(memsz,count+4)
                for h in e.headers:
                    if h[2] & 0x400 and h[5]:
                        self.assertGreaterEqual(h[3],va)
                        self.assertLessEqual(h[3]+h[5],va+memsz)
                self.execute(exe)

    def test_f148_flag_union_after_order_and_partial_links(self):
        for merge in [False,True]:
            for first,second,wanted in [('a','aw',3),('a','ax',6),('aw','awx',7)]:
                objects = []
                for i,flags in enumerate([first,second]):
                    flags += 'M' if merge else ''
                    suffix = ',8' if merge else ''
                    objects.append(self.source(f'flags{i}.s',
                        f'.section .aggregate,"{flags}",@progbits{suffix}\n.quad {i+1}\n'))
                for driver in self.drivers:
                    for order in [objects,objects[::-1]]:
                        out,r = self.link(driver,order,['-r'],ok=False)
                        if merge and 'w' in (first+second) and driver in ('lld','bald-lld'):
                            self.assertNotEqual(r.returncode,0)
                            self.assertIn('writable SHF_MERGE',r.stderr)
                            continue
                        self.assertEqual(r.returncode,0,r.stderr)
                        out,_ = self.link(driver,[out],['-r'])
                        e = Elf(out)
                        self.assertEqual(e.sections['.aggregate'][2]&7,wanted)
                        self.assertEqual(e.sections['.aggregate'][5],16)

    def test_f148_contributor_removal_clears_aggregate_permissions(self):
        for driver in ['bald-gnu','bald-lld']:
            read = self.source('read.s','.section .aggregate,"a",@progbits\n.quad 7\n')
            for flags,wanted in [('awx',7),('aw',3),('a',2),('ax',6),('a',2)]:
                edit = self.source('edit.s',f'.section .aggregate,"{flags}",@progbits\n.quad 9\n')
                out,_ = self.checked(driver,[read,edit],['-e','0'],output=self.root/(driver+'-flags'))
                self.assertEqual(Elf(out).sections['.aggregate'][2]&7,wanted)

    def test_f149_link_order_follows_gc_partial_and_owner_edits(self):
        for selected in ['a','b','a']:
            start = self.source('start.s', f'.text\n.globl _start\n_start:call {selected}\n'
                                'mov %eax,%edi\nmov $60,%eax\nsyscall\n')
            obj = self.source('owners.s',''.join(
                f'.section .text.{n},"ax",@progbits\n.globl {n}\n{n}:mov $42,%eax\nret\n'
                f'.section .meta.{n},"ao",@progbits,.text.{n}\n.quad {n}\n'
                for n in ['a','b','dead']))
            for driver in self.drivers:
                partial,_ = self.link(driver,[obj],['-r'])
                for inputs in [[start,obj],[start,partial]]:
                    out,_ = self.checked(driver,inputs,['--gc-sections'], output=self.root/(driver+'-owners'))
                    e = Elf(out)
                    self.assertIn('.meta.'+selected,e.sections)
                    for name in ['a','b','dead']:
                        if name != selected:
                            self.assertNotIn('.meta.'+name,e.sections)
                    h = e.sections['.meta.'+selected]
                    owner = e.headers[h[6]]
                    ptr = struct.unpack('<Q',e.section_bytes(h))[0]
                    self.assertEqual(ptr,e.symbols()[selected][0])
                    self.assertLessEqual(owner[3],ptr)
                    self.assertLess(ptr,owner[3]+owner[5])
                    self.execute(out)

    def test_f150_elf32_header_search_at_signed_boundaries(self):
        # Signed data-relative table words represent unsigned target addresses.
        obj = self.source('unwind.s',''.join(
            f'.section .text.f{i},"ax",@progbits\n.globl f{i}\n.type f{i},@function\n'
            f'f{i}:\n.cfi_startproc\nnop\nret\n.cfi_endproc\n'
            for i in [2,0,1]),['-m32'])
        for base in [0x410000,0x7fff0000,0xffff0000]:
            for driver in self.drivers:
                out,_ = self.checked(driver,[obj],['-m','elf_i386','--eh-frame-hdr',
                                               '-Ttext='+hex(base),'-e','f0'])
                e = Elf(out)
                h = e.sections['.eh_frame_hdr']
                data = e.section_bytes(h)
                self.assertEqual(data[:4],bytes([1,0x1b,3,0x3b]))
                count = struct.unpack_from('<I',data,8)[0]
                self.assertEqual(count,3)
                entries = [struct.unpack_from('<ii',data,12+8*i) for i in range(count)]
                pcs = [(h[3]+pc)&0xffffffff for pc,_ in entries]
                self.assertEqual(pcs, sorted(e.symbols()[f'f{i}'][0] for i in range(3)))
                frame = e.sections['.eh_frame']
                for _,fde in entries:
                    addr = (h[3]+fde)&0xffffffff
                    self.assertTrue(frame[3] <= addr < frame[3]+frame[5])


if __name__ == '__main__':
    unittest.main()
