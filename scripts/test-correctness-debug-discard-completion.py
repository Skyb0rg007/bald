#!/usr/bin/env python3
"""F61: dead-range traversal, COMDAT twins and emitted Wasm debug locations."""
from pathlib import Path
import struct
import re
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Completion(Audit):
    def test_f61_dead_range_precedes_live_after_partial_and_compression(self):
        main = self.obj('main', '.text\n.globl _start\n_start:ret\n')
        for section in ['.debug_ranges','.debug_loc']:
            for twin in [False,True]:
                winner = self.obj('winner', '.section .text.group,"axG",@progbits,group,comdat\n.globl group\ngroup:\nlocal_dead:ret\n.zero 7\n')
                loser = self.obj('loser', '.section .text.group,"axG",@progbits,group,comdat\n.globl group\ngroup:\nlocal_dead:ret\n.zero 7\n'
                    '.section .text.live,"ax"\n.globl live\nlive:ret\n'
                    f'.section {section},"",@progbits\n.quad local_dead+0,local_dead+1\n'
                    +('.short 1\n.byte 0x50\n' if section=='.debug_loc' else '')
                    +'.quad live,live+1\n'+('.short 1\n.byte 0x51\n' if section=='.debug_loc' else '')+'.quad 0,0\n.fill 256,1,0\n')
                for flavor in ['bald','ld.lld']:
                    for packed in ['none','zlib','zlib-gnu']:
                        inputs = [winner,loser]
                        # In the twin control, the reference to the losing
                        # local survives a first partial producer boundary.
                        if twin:
                            r,p = self.link(flavor,[loser],['-r'],output='partial')
                            self.assertEqual(r.returncode,0,r.stderr)
                            inputs = [winner,p]
                        if packed!='none':
                            q=self.root/'packed.o'
                            self.checked(['objcopy','--compress-debug-sections='+packed,inputs[1],q])
                            inputs=[inputs[0],q]
                        flags=['--gc-sections','-u','live']+(['-u','group'] if twin else [])
                        r,ref=self.link(flavor,[main,*inputs],flags,reference=True,output='ref')
                        self.assertEqual(r.returncode,0,r.stderr)
                        out,_=self.compare(flavor,[main,*inputs],flags)
                        raw=elf(out)['sections'][section][1]
                        # Traverse independently: the first dead entry must
                        # never become the terminating 0,0 pair.
                        at=0; ranges=[]
                        while True:
                            lo,hi=struct.unpack_from('<QQ',raw,at);at+=16
                            if (lo,hi)==(0,0):break
                            ranges.append((lo,hi))
                            if section=='.debug_loc':
                                length=struct.unpack_from('<H',raw,at)[0];at+=2+length
                        self.assertEqual(len(ranges),2,(flavor,packed,twin,ranges))
                        self.assertEqual(ranges[1][1]-ranges[1][0],1)
                        decoded=self.root/'ref-decoded'
                        self.checked(['objcopy','--decompress-debug-sections',ref,decoded])
                        refraw=elf(decoded)['sections'][section][1]
                        if flavor=='ld.lld' and packed=='zlib-gnu':
                            # Pinned LLD applies its zero tombstone to the legacy
                            # name and retains the end addend; Bald normalizes
                            # names and emits the ordinary list tombstone.
                            self.assertEqual(struct.unpack_from('<QQ',refraw),(0,1))
                            self.assertEqual(struct.unpack_from('<QQ',raw),(1,1))
                        elif flavor=='bald' and section=='.debug_loc' and not twin:
                            # GNU's zero pair ends this list prematurely.
                            # Preserve Bald's nonterminating location tombstone.
                            self.assertEqual(struct.unpack_from('<QQ',refraw),(0,0))
                            self.assertEqual(struct.unpack_from('<QQ',raw),(1,1))
                        elif flavor=='bald' and twin:
                            for path,data in [(out,raw),(decoded,refraw)]:
                                address=Elf(path).symbols()['group'][0]
                                self.assertEqual(struct.unpack_from('<QQ',data),(address,address+1))
                        else:
                            self.assertEqual(struct.unpack_from('<QQ',raw),struct.unpack_from('<QQ',refraw),(flavor,packed,twin))


    def test_f61_ordered_dead_relocation_rules_after_name_normalization(self):
        for section in ['.debug_ranges','.debug_loc']:
            obj=self.obj('rules','.text\n.globl _start\n_start:ret\n.section .text.dead,"ax"\ndead:ret\n'
                +f'.section {section},"",@progbits\n.quad dead,dead+1\n.fill 256,1,0\n')
            packed=self.root/'packed.o'
            self.checked(['objcopy','--compress-debug-sections=zlib-gnu',obj,packed])
            for reverse,value in [(False,42),(True,7)]:
                rules=['.debug_*=7',section+'=42']
                if reverse:rules.reverse()
                flags=['--gc-sections']
                for rule in rules:flags+=['-z','dead-reloc-in-nonalloc='+rule]
                for flavor in ['bald','ld.lld']:
                    out,_=self.compare(flavor,[packed],flags)
                    self.assertEqual(struct.unpack_from('<QQ',elf(out)['sections'][section][1]),(value,value))

    def test_f61_wasm_emitted_unreferenced_and_removed_debug_locations(self):
        for arch in ['wasm32','wasm64']:
            source=self.root/'debug.c'
            for value in [1,7,1]:
                source.write_text('__attribute__((section("grp"))) int used_data='+str(value)+';\n'
                    '__attribute__((section("grp"))) int unref_data=42;\nint unused_data=7;\nint f(void){return used_data;}\n')
                obj=self.root/'debug.o'
                self.checked(['clang','--target='+arch+'-unknown-unknown','-O1','-g','-c',source,'-o',obj])
                for no_gc in [False,True]:
                    for partial in [False,True]:
                        flags=['--no-entry','--export=f']+(['--no-gc-sections'] if no_gc else [])+(['-mwasm64'] if arch=='wasm64' else [])
                        results=[]
                        for reference in [True,False]:
                            inputs=[obj]
                            if partial:
                                r,p=self.link('wasm-ld',inputs,['-r']+(['-mwasm64'] if arch=='wasm64' else []),output='part',reference=reference)
                                self.assertEqual(r.returncode,0,r.stderr);inputs=[p]
                            r,out=self.link('wasm-ld',inputs,flags,output='wasm-ref' if reference else 'wasm-out',reference=reference,warm=not reference)
                            self.assertEqual(r.returncode,0,r.stderr)
                            text=self.checked(['llvm-dwarfdump','--debug-info',out]).decode()
                            locations={}
                            for record in text.split('DW_TAG_variable')[1:]:
                                name=re.search(r'DW_AT_name\s*\("([^"]+)"\)',record)
                                addr=re.search(r'DW_OP_addr 0x([0-9a-f]+)',record)
                                if name and addr:locations[name[1]]=int(addr[1],16)
                            self.assertEqual(set(locations),{'used_data','unref_data','unused_data'},text)
                            self.assertEqual(locations['unref_data'],locations['used_data']+4)
                            if no_gc:self.assertLess(locations['unused_data'],0x20000)
                            else:self.assertEqual(locations['unused_data'],(1<<(32 if arch=='wasm32' else 64))-1)
                            results.append({name: addr-locations['used_data'] if addr<0x20000 else addr for name,addr in locations.items()})
                        self.assertEqual(*results)


if __name__=='__main__':unittest.main()
