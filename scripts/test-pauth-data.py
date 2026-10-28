#!/usr/bin/env python3
"""AArch64 authenticated ELF data records, with documented LLD23 ABI exceptions."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
AUTH_ABS64, AUTH_RELATIVE, AUTH_IRELATIVE = 580, 1041, 1044
SCHEMA = 0xF123456711223344


class AuthenticatedData(Audit):
    def auth_object(self, name, definition='target: ret\n', *, big=False, schema=SCHEMA,
                    addend=5, section='.data', leading='', tail='', entry='ret', auth_offsets=None):
        source = ('.text\n.globl _start\n_start: '+entry+'\n'+definition+
                  '\n.section '+section+',"'+('aw' if section.startswith('.data') else 'a')+'",@progbits\n'+leading+
                  '.globl holder\nholder: .quad '+str(schema)+'\n.reloc .-8,R_AARCH64_ABS64,target+'+str(addend)+'\n'+tail)
        obj = self.obj(name, source, 'aarch64_be-linux-gnu' if big else 'aarch64-linux-gnu')
        # Host clang18 predates the authenticated relocation names. Change
        # only the ELF relocation number, retaining its real symbol/addend.
        data = bytearray(obj.read_bytes())
        endian = '>' if big else '<'
        shoff = struct.unpack_from(endian+'Q',data,40)[0]
        count = struct.unpack_from(endian+'H',data,60)[0]
        changed = 0
        for i in range(count):
            row = struct.unpack_from(endian+'IIQQQQIIQQ',data,shoff+64*i)
            if row[1] == 4:
                for at in range(row[4],row[4]+row[5],24):
                    info = struct.unpack_from(endian+'Q',data,at+8)[0]
                    offset = struct.unpack_from(endian+'Q',data,at)[0]
                    selected = changed == 0 if auth_offsets is None else offset in auth_offsets
                    if info & 0xffffffff == 257 and selected:
                        struct.pack_into(endian+'Q',data,at+8,(info & ~0xffffffff)|AUTH_ABS64)
                        changed += 1
        self.assertEqual(changed,1 if auth_offsets is None else len(auth_offsets))
        obj.write_bytes(data)
        return obj

    def linked(self, objects, flags=(), reference=False):
        result,path = self.link('ld.lld',objects,flags,reference=reference)
        self.assertEqual(result.returncode,0,result.stderr)
        return elf(path)

    def records(self, output):
        rows=[]
        for header,data in output['sections'].values():
            if header[1] == 4 and header[2] & 2:
                rows += list(struct.iter_unpack(output['endian']+'QQq',data))
        return rows

    def test_bound_local_data_preserves_full_schema_in_static_pie_shared_and_be(self):
        for big in [False,True]:
            obj=self.auth_object('bound',big=big)
            for flags in [[],['-static'],['-pie'],['-shared'],['-shared','-Bsymbolic']]:
                for reference in [True,False]:
                    output=self.linked([obj],flags,reference)
                    records=self.records(output)
                    self.assertEqual(len(records),1,(big,flags,reference,records))
                    self.assertEqual(records[0][1],AUTH_RELATIVE)
                    self.assertEqual(records[0][2],output['sections']['.text'][0][3]+4+5)
                    self.assertEqual(output['sections']['.data'][1],struct.pack(output['endian']+'Q',SCHEMA))

    def test_preemptible_export_uses_symbolic_auth_record(self):
        obj=self.auth_object('export','.globl target\n.type target,@function\ntarget: ret\n')
        for reference in [True,False]:
            output=self.linked([obj],['-shared'],reference)
            records=self.records(output)
            self.assertEqual(len(records),1)
            self.assertEqual(records[0][1]&0xffffffff,AUTH_ABS64)
            self.assertGreater(records[0][1]>>32,0)
            self.assertEqual(records[0][2],5)
            self.assertEqual(output['sections']['.data'][1],struct.pack('<Q',SCHEMA))

    def test_imported_functions_and_objects_keep_auth_symbolic_records(self):
        obj=self.auth_object('import','')
        for function in [False,True]:
            for protected in [False,True]:
                source='.globl target\n'+('.protected target\n' if protected else '')
                source+=('.text\n.type target,@function\ntarget: ret\n' if function else '.data\n.type target,@object\ntarget: .quad 11\n.size target,8\n')
                provider=self.obj('provider',source,'aarch64-linux-gnu')
                result,dso=self.link('ld.lld',[provider],['-shared'],output='libauth.so',reference=True)
                self.assertEqual(result.returncode,0,result.stderr)
                for flags in [[],['-pie'],['-shared']]:
                    for reference in [True,False]:
                        output=self.linked([obj,dso],flags,reference)
                        records=self.records(output)
                        self.assertEqual(len(records),1,(function,protected,flags,reference,records))
                        self.assertEqual(records[0][1]&0xffffffff,AUTH_ABS64)
                        self.assertGreater(records[0][1]>>32,0)
                        self.assertEqual(records[0][2],5)
                        self.assertNotIn('.plt',output['sections'])
                        self.assertNotIn('.iplt',output['sections'])
                        self.assertEqual(output['sections']['.data'][1],struct.pack('<Q',SCHEMA))

    def test_both_driver_personalities_keep_static_authenticated_records(self):
        obj=self.auth_object('drivers')
        for flavor in ['bald','ld.lld']:
            for flags in [[],['-pie'],['-shared']]:
                result,path=self.link(flavor,[obj],flags)
                self.assertEqual(result.returncode,0,result.stderr)
                output=elf(path)
                self.assertEqual(self.records(output)[0][1],AUTH_RELATIVE)
                self.assertEqual(output['sections']['.data'][1],struct.pack('<Q',SCHEMA))

    def test_absolute_auth_uses_symbol_zero_without_an_aslr_base(self):
        # ABI-correct exception: pinned LLD23 emits AUTH_RELATIVE for SHN_ABS,
        # which would incorrectly add the loader base to a fixed pointer.
        obj=self.auth_object('absolute','.globl target\n.set target,17\n')
        for flags in [[],['-static'],['-pie'],['-shared','-Bsymbolic']]:
            output=self.linked([obj],flags)
            records=self.records(output)
            self.assertEqual([(r[1],r[2]) for r in records],[(AUTH_ABS64,22)])
            self.assertEqual(output['sections']['.data'][1],struct.pack('<Q',SCHEMA))

    def test_statically_unbound_weak_is_null_regardless_of_schema_and_addend(self):
        # Arm PAUTHABI Encoding the signing schema requires nullptr. LLD23
        # incorrectly emits AUTH_RELATIVE; LLVMmain's plain-addend alternative
        # also differs from the ABI for nonzero addends.
        for big in [False,True]:
            obj=self.auth_object('weak','.weak target\n',big=big)
            for flags in [[],['-static'],['-pie']]:
                output=self.linked([obj],flags)
                self.assertEqual(self.records(output),[])
                self.assertEqual(output['sections']['.data'][1],bytes(8))
        output=self.linked([obj],['-shared'])
        records=self.records(output)
        self.assertEqual(len(records),1)
        self.assertEqual(records[0][1]&0xffffffff,AUTH_ABS64)
        self.assertGreater(records[0][1]>>32,0)

    def test_local_ifunc_uses_original_resolver_with_or_without_unsigned_address(self):
        for mixed in [False,True]:
            tail='.quad target\n' if mixed else ''
            obj=self.auth_object('ifunc','.globl target\n.hidden target\n.type target,@gnu_indirect_function\ntarget: ret\n',tail=tail)
            # Patch only the first ABS64 relocation: the helper above patches
            # every ABS64, so create the unsigned word independently instead.
            for flags in [[],['-pie'],['-shared']]:
                output=self.linked([obj],flags)
                auth=[r for r in self.records(output) if r[1]&0xffffffff==AUTH_IRELATIVE]
                self.assertEqual(len(auth),1)
                self.assertEqual(auth[0][2],output['sections']['.text'][0][3]+4+5)
                if not mixed:
                    self.assertNotIn('.iplt',output['sections'])
                    self.assertFalse(any(r[1]&0xffffffff==1032 for r in self.records(output)))

    def test_mixed_dynamic_records_sort_before_final_big_endian_table_swap(self):
        # IFUNC authentication follows the ABI beyond pinned LLD23's subset.
        # Check the finished ELF, not just the little-endian staging buffer.
        definition=('.globl target\n.hidden target\n.type target,@gnu_indirect_function\n'
                    'target: ret\n.type bound,@object\nbound: .quad 99\n')
        tail=('.quad bound\n.quad external\n.quad '+str(SCHEMA)+
              '\n.reloc .-8,R_AARCH64_ABS64,bound+7\n.quad '+str(SCHEMA)+
              '\n.reloc .-8,R_AARCH64_ABS64,external+11\n')
        for big in [False,True]:
            obj=self.auth_object('mixed-order',definition,big=big,tail=tail,auth_offsets=(0,24,32))
            for flags in [[],['-z','nocombreloc']]:
                output=self.linked([obj],['-shared',*flags])
                rows=self.records(output)
                kinds=[row[1]&0xffffffff for row in rows]
                self.assertEqual(kinds[0],1027,(big,flags,kinds))  # DT_RELACOUNT prefix.
                self.assertEqual(kinds[-1],AUTH_IRELATIVE)
                self.assertCountEqual(kinds,[1027,257,AUTH_RELATIVE,AUTH_ABS64,AUTH_IRELATIVE])
                data_address=output['sections']['.data'][0][3]
                by_place={row[0]-data_address: row for row in rows}
                self.assertEqual({place: row[1]&0xffffffff for place,row in by_place.items()},
                                 {0:AUTH_IRELATIVE,8:1027,16:257,24:AUTH_RELATIVE,32:AUTH_ABS64})
                text=output['sections']['.text'][0][3]
                self.assertEqual(by_place[0][2],text+9)
                self.assertEqual(by_place[8][2],text+8)
                self.assertEqual(by_place[24][2],text+15)
                self.assertEqual(by_place[16][1]>>32,by_place[32][1]>>32)
                self.assertGreater(by_place[32][1]>>32,0)
                self.assertEqual(by_place[32][2],11)
                for offset in [0,24,32]:
                    self.assertEqual(struct.unpack_from(output['endian']+'Q',
                                     output['sections']['.data'][1],offset)[0],SCHEMA)
                tags=dict(struct.iter_unpack(output['endian']+'qQ',output['sections']['.dynamic'][1]))
                self.assertEqual(tags[0x6ffffff9],1)
                self.assertEqual(tags[8],5*24)
                self.assertEqual(tags[9],24)

    def test_relocatable_link_retains_schema_and_auth_relocation(self):
        obj=self.auth_object('partial')
        for reference in [True,False]:
            result,partial=self.link('ld.lld',[obj],['-r'],reference=reference,output='partial.o')
            self.assertEqual(result.returncode,0,result.stderr)
            image=elf(partial)
            records=[r for header,data in image['sections'].values() if header[1]==4
                     for r in struct.iter_unpack(image['endian']+'QQq',data)]
            self.assertEqual(len(records),1)
            self.assertEqual(records[0][1]&0xffffffff,AUTH_ABS64)
            self.assertEqual(records[0][2],9)
            self.assertEqual(image['sections']['.data'][1],struct.pack('<Q',SCHEMA))
            self.assertEqual(self.records(self.linked([partial],['-pie']))[0][1],AUTH_RELATIVE)

    def test_gc_drops_dead_authenticated_pointer_without_dynamic_sections(self):
        obj=self.auth_object('dead',section='.data.dead')
        for reference in [True,False]:
            output=self.linked([obj],['--gc-sections'],reference)
            self.assertEqual(self.records(output),[])
            self.assertNotIn('.data.dead',output['sections'])

    def test_readonly_auth_requires_notext_and_cannot_use_copy_or_plt_fallback(self):
        obj=self.auth_object('readonly',section='.auth_ro')
        for reference in [True,False]:
            result,_=self.link('ld.lld',[obj],reference=reference)
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b'AUTH_ABS64',result.stderr)
            output=self.linked([obj],['-z','notext'],reference)
            self.assertEqual(self.records(output)[0][1],AUTH_RELATIVE)
            self.assertEqual(output['sections']['.auth_ro'][1],struct.pack('<Q',SCHEMA))

    def test_auth_relr_changes_only_low32_and_preserves_reserved_schema_bits(self):
        for big in [False,True]:
            obj=self.auth_object('packed',big=big,leading='.p2align 3\n')
            for flags in [[],['--no-apply-dynamic-relocs']]:
                output=self.linked([obj],['-pie','-z','pack-relative-relocs',*flags])
                packed=[(header,data) for header,data in output['sections'].values() if header[1]==0x70000004]
                self.assertEqual(len(packed),1)
                self.assertEqual(struct.unpack_from(output['endian']+'Q',packed[0][1])[0],output['sections']['.data'][0][3])
                value=struct.unpack_from(output['endian']+'Q',output['sections']['.data'][1])[0]
                self.assertEqual(value>>32,SCHEMA>>32)
                self.assertEqual(value&0xffffffff,output['sections']['.text'][0][3]+9)
                self.assertFalse(any(r[1]&0xffffffff==AUTH_RELATIVE for r in self.records(output)))

    def test_emit_relocs_keeps_authentication_type_addend_and_schema(self):
        obj=self.auth_object('emit')
        for reference in [True,False]:
            output=self.linked([obj],['-pie','--emit-relocs'],reference)
            emitted=[r for header,data in output['sections'].values() if header[1]==4 and not header[2]&2
                     for r in struct.iter_unpack(output['endian']+'QQq',data)]
            self.assertEqual(len(emitted),1)
            self.assertEqual(emitted[0][1]&0xffffffff,AUTH_ABS64)
            self.assertEqual(emitted[0][2],9)
            self.assertEqual(output['sections']['.data'][1],struct.pack('<Q',SCHEMA))
            self.assertEqual(self.records(output)[0][1],AUTH_RELATIVE)

    def test_retained_auth_schema_edits_and_resized_inputs_match_fresh_output(self):
        flags=['-pie','-z','pack-relative-relocs','--spare-program-headers=4']
        obj=self.auth_object('cached',leading='.p2align 3\n')
        first,path=self.link('ld.lld',[obj],flags,warm=True)
        self.assertEqual(first.returncode,0,first.stderr)
        repeated,path=self.link('ld.lld',[obj],flags,warm=True)
        self.assertEqual(repeated.returncode,0,repeated.stderr)
        self.assertIn(b'null-link:',repeated.stderr)
        for schema,tail in [(SCHEMA^(1<<48),''),(SCHEMA,'.space 4096\n')]:
            obj=self.auth_object('cached',schema=schema,leading='.p2align 3\n',tail=tail)
            retained,path=self.link('ld.lld',[obj],flags,warm=True)
            self.assertEqual(retained.returncode,0,retained.stderr)
            image=path.read_bytes()
            fresh,fresh_path=self.link('ld.lld',[obj],[*flags,'--incremental'],output='fresh-output')
            self.assertEqual(fresh.returncode,0,fresh.stderr)
            self.assertEqual(image,fresh_path.read_bytes())
            output=elf(path)
            value=struct.unpack_from('<Q',output['sections']['.data'][1])[0]
            self.assertEqual(value>>32,schema>>32)
            self.assertEqual(value&0xffffffff,output['sections']['.text'][0][3]+9)

    def test_no_apply_dynamic_relocations_preserves_auth_schema(self):
        obj=self.auth_object('noapply')
        for reference in [True,False]:
            output=self.linked([obj],['-pie','--no-apply-dynamic-relocs'],reference)
            self.assertEqual(output['sections']['.data'][1],struct.pack('<Q',SCHEMA))
            self.assertEqual(self.records(output)[0][1],AUTH_RELATIVE)


if __name__=='__main__':
    unittest.main()
