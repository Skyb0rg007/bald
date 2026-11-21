#!/usr/bin/env python3
"""F50: table eligibility, contributor retirement and malformed SafeSEH rows."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_pe_image import Pe

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Completion(Audit):
    def test_f50_contributor_retirement_comdat_and_merge(self):
        for arch in ['x86_64','i686','aarch64']:
            prefix='_' if arch=='i686' else ''
            word='.long' if arch=='i686' else '.quad'
            width=4 if arch=='i686' else 8
            target=arch+'-windows-msvc'
            feat='.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,0x4801\n'
            call=f'bl {prefix}target' if arch=='aarch64' else f'call {prefix}target'
            main=self.obj('entry',feat+f'.text\n.def {prefix}entry; .scl 2; .type 32; .endef\n.globl {prefix}entry\n{prefix}entry:{call}\nret\n',target)
            winners=[]
            for n in [0,1]:
                winners.append(self.obj('winner'+str(n),feat+f'.section .text$target,"xr",discard,{prefix}target\n.def {prefix}target; .scl 2; .type 32; .endef\n.globl {prefix}target\n{prefix}target:\n'+('nop\n'*n)+'ret\n',target))
            table_field=0x50 if width==4 else 0x80
            flags_field=0x58 if width==4 else 0x90
            config=self.obj('config',feat+f'.section .rdata$config,"dr"\n.p2align 3\n.globl {prefix}_load_config_used\n{prefix}_load_config_used:\n.long 0x140\n.zero {table_field-4}\n{word} {prefix}__guard_fids_table,{prefix}__guard_fids_count\n.long {prefix}__guard_flags\n.zero {0x140-flags_field-4}\n',target)
            for merge in [False,True]:
                flags=['/entry:entry','/subsystem:console','/nodefaultlib','/guard:cf','/safeseh:no','/opt:ref,noicf','/timestamp:0']+(['/merge:.rdata=.text'] if merge else [])
                for step,owners in enumerate([[True,True],[False,True],[False,False],[True,False],[True,True]]):
                    hints=[]
                    for i,present in enumerate(owners):
                        hints.append(self.obj('hint'+str(i),feat+f'.globl {prefix}target\n.section .gfids$y,"dr"\n'+(f'.symidx {prefix}target\n' if present else ''),target))
                    inputs=[main,config,*hints,*(winners if step%2==0 else reversed(winners))]
                    out,log=self.compare('lld-link',inputs,flags)
                    r,ref=self.link('lld-link',inputs,flags,reference=True,output='ref')
                    self.assertEqual(r.returncode,0,r.stderr)
                    tables=[]
                    for path in [out,ref]:
                        pe=Pe(path);cfg,size=pe.directory(10)
                        self.assertEqual(size,0x140)
                        count=pe.integer(cfg+table_field+width)
                        self.assertEqual(count,1+int(any(owners)),(arch,merge,owners))
                        table=pe.integer(cfg+table_field)-pe.base
                        values=[pe.integer(table+i*4,4) for i in range(count)]
                        self.assertEqual(values,sorted(set(values)))
                        self.assertTrue(pe.integer(cfg+flags_field,4)&0x500==0x500)
                        for rva in values: pe.offset(rva,1)
                        tables.append(values)
                    if step:self.assertTrue('patch-link:' in log or 'fell back' in log or 'declined:' in log or "ignoring '/incremental' because REF is enabled" in log,log)


    def test_f50_guard_config_warning_refresh_after_size_edits(self):
        for arch in ['x86_64','i686','aarch64']:
            prefix='_' if arch=='i686' else ''
            word='.long' if arch=='i686' else '.quad'
            table_field=0x50 if arch=='i686' else 0x80
            flags_field=0x58 if arch=='i686' else 0x90
            target=arch+'-windows-msvc'
            entry=self.obj('entry',f'.text\n.def {prefix}entry; .scl 2; .type 32; .endef\n.globl {prefix}entry\n{prefix}entry:ret\n',target)
            flags=['/entry:entry','/subsystem:console','/nodefaultlib','/guard:cf,longjmp,ehcont','/safeseh:no','/timestamp:0']
            ends=[0x5c,0x78,0xac] if arch=='i686' else [0x94,0xc0,0x118]
            # Keep the guard fields valid so only the declared size controls
            # the warnings; the other guard tables and their counts are empty.
            for size in [0x140,0x20,0x20,0x140,*[n-1 for n in ends],*ends,0x140]:
                config=self.obj('config',f'.section .rdata$config,"dr"\n.p2align 3\n.globl {prefix}_load_config_used\n{prefix}_load_config_used:\n.long {size}\n.zero {table_field-4}\n{word} {prefix}__guard_fids_table,{prefix}__guard_fids_count\n.long {prefix}__guard_flags\n.zero {0x140-flags_field-4}\n',target)
                out,log=self.compare('lld-link',[entry,config],flags)
                r,_=self.link('lld-link',[entry,config],[*flags,'/incremental'],output='fresh/out')
                self.assertEqual(r.returncode,0,r.stderr)
                warnings=lambda text:[line.split('warning:',1)[1] for line in text.splitlines() if 'warning:' in line and 'load_config_used' in line]
                self.assertEqual(warnings(log),warnings(r.stderr.decode()),(arch,size,log,r.stderr))
                if size==0x140:self.assertEqual(warnings(log),[])
                else:
                    missing=next((name for name,end in zip(['GuardFlags','GuardLongJumpTargetCount','GuardEHContinuationCount'],ends) if size<end),None)
                    self.assertEqual(bool(warnings(log)),missing is not None)
                    if missing:self.assertIn(missing,warnings(log)[0])

    def test_f50_table_specific_target_eligibility(self):
        # Explicit compiler metadata and implicit address-taken function
        # discovery have different rules; use LLD as the per-table oracle.
        feat='.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,0x4801\n'
        for kind,field,table in [('.gfids$y',0x80,'fids'),('.giats$y',0xa0,'iat'),('.gljmp$y',0xb0,'longjmp'),('.gehcont$y',0x108,'eh_cont')]:
            config=self.obj('config',feat+'.section .rdata$config,"dr"\n.p2align 3\n.globl _load_config_used\n_load_config_used:\n.long 0x140\n'
                +f'.zero {field-4}\n.quad __guard_{table}_table,__guard_{table}_count\n.zero {0x140-field-16}\n','x86_64-windows-msvc')
            for executable in [False,True]:
                for typed in [False,True]:
                    for local in [False,True]:
                        with self.subTest(kind=kind,executable=executable,typed=typed,local=local):
                            source=feat+'.text\n.def entry; .scl 2; .type 32; .endef\n.globl entry\nentry:ret\n'
                            source+=f'.section .target,"{"xr" if executable else "dw"}"\n.def target; .scl {3 if local else 2}; .type {32 if typed else 0}; .endef\n'
                            source+=('' if local else '.globl target\n')+'target:ret\n'+f'.section {kind},"dr"\n.symidx target\n'
                            obj=self.obj('eligibility',source,'x86_64-windows-msvc')
                            flags=['/entry:entry','/subsystem:console','/nodefaultlib','/guard:cf,longjmp,ehcont','/safeseh:no','/opt:noref']
                            counts=[]
                            for reference in [True,False]:
                                r,out=self.link('lld-link',[obj,config],flags,output='eligibility'+str(reference),reference=reference)
                                self.assertEqual(r.returncode,0,r.stderr)
                                pe=Pe(out);cfg,_=pe.directory(10)
                                counts.append(pe.integer(cfg+field+8))
                            self.assertEqual(*counts)


    def test_f50_guard_auxiliary_record_and_merge(self):
        # LLD skips auxiliary rows silently, and ignores a malformed index
        # section or an out-of-range index with a warning. These are accepted
        # inputs; compare the emitted guard counts as well as diagnostics.
        kinds = [('.gfids$y', 'guard_fids', 0x50, 0x80),
                 ('.giats$y', 'guard_iat', 0x68, 0xa0),
                 ('.gljmp$y', 'guard_longjmp', 0x70, 0xb0),
                 ('.gehcont$y', 'guard_eh_cont', 0xa4, 0x108),
                 ('.sxdata', 'safe_se_handler', 0x40, None)]
        feat='.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,0x4801\n'
        for arch in ['x86_64','i686','aarch64']:
            prefix='_' if arch=='i686' else ''
            width=4 if arch=='i686' else 8
            word='.long' if width==4 else '.quad'
            for kind,table,pe32_field,pe64_field in kinds:
                if kind=='.sxdata' and arch!='i686':continue
                field=pe32_field if width==4 else pe64_field
                source=feat+f'.text\n.globl {prefix}entry\n{prefix}entry:ret\n'
                source+=f'.globl {prefix}target\n{prefix}target:ret\n.section {kind},"dr"\n.symidx {prefix}target\n'
                good=self.obj('good',source,arch+'-windows-msvc')
                config=self.obj('config',feat+f'.section .rdata$config,"dr"\n.p2align 3\n'
                    +f'.globl {prefix}_load_config_used\n{prefix}_load_config_used:\n.long 0x140\n.zero {field-4}\n'
                    +f'{word} {prefix}__{table}_table,{prefix}__{table}_count\n.zero {0x140-field-2*width}\n',arch+'-windows-msvc')
                data=bytearray(good.read_bytes()); symbols,count=struct.unpack_from('<II',data,8)
                # A section definition has an auxiliary row whose raw bytes
                # must never be interpreted as a guard-table symbol.
                i=0;aux=None
                while i<count:
                    n=data[symbols+i*18+17]
                    if n:aux=i+1;break
                    i+=n+1
                self.assertIsNotNone(aux)
                sections=struct.unpack_from('<H',data,2)[0]
                for i in range(sections):
                    row=20+i*40
                    name=data[row:row+8].rstrip(b'\0')
                    if name.startswith(b'/'):
                        start=symbols+count*18+int(name[1:])
                        name=data[start:].split(b'\0')[0]
                    if name==kind.encode():
                        raw=struct.unpack_from('<I',data,row+20)[0];break
                else:self.fail('metadata section missing')
                auxiliary=bytearray(data);struct.pack_into('<I',auxiliary,raw,aux)
                short=bytearray(data);struct.pack_into('<I',short,row+16,3)
                missing=bytearray(data);struct.pack_into('<I',missing,raw,count+99)
                bad=self.root/'bad.obj'
                for merge in [False,True]:
                    flags=['/entry:entry','/subsystem:console','/nodefaultlib','/guard:cf,longjmp,ehcont',
                           '/safeseh' if kind=='.sxdata' else '/safeseh:no','/timestamp:0']+(['/merge:.rdata=.text'] if merge else [])
                    baseline=None
                    for label,payload,warn in [('good',data,False),('auxiliary',auxiliary,False),
                                               ('short',short,True),('missing',missing,True),('good-again',data,False)]:
                        with self.subTest(arch=arch,kind=kind,merge=merge,label=label):
                            bad.write_bytes(payload)
                            out,log=self.compare('lld-link',[bad,config],flags)
                            reference,ref=self.link('lld-link',[bad,config],flags,reference=True,output='reference')
                            self.assertEqual(reference.returncode,0,reference.stderr)
                            for diagnostic in [log,reference.stderr.decode()]:
                                warnings=[line for line in diagnostic.splitlines() if 'symbol table index' in line]
                                self.assertEqual(bool(warnings),warn,diagnostic)
                                if warn:self.assertTrue(any(kind in warning for warning in warnings),diagnostic)
                            counts=[]
                            for path in [out,ref]:
                                pe=Pe(path);cfg,size=pe.directory(10)
                                self.assertEqual(size,0x140)
                                counts.append(pe.integer(cfg+field+width))
                            self.assertEqual(*counts)
                            if label=='good':
                                baseline=counts[0]
                                self.assertGreater(baseline,0)
                            else:self.assertEqual(counts[0],baseline if label=='good-again' else baseline-1)


if __name__=='__main__':unittest.main()
