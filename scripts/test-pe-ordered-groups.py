#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""TLS templates and callback arrays keep their semantic order after edits."""
import os
import re
import uuid
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script
pe=load_script('pe-emulate.py')
BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())

class OrderedGroups(unittest.TestCase):
    def test_tls_and_callback_offsets_replay_unchanged_consumers(self):
        self.exercise('combined')

    def test_tls_only_growth_preserves_callback_geometry(self):
        self.exercise('tls')

    def test_callback_only_growth_preserves_tls_geometry(self):
        self.exercise('callbacks')

    def test_bss_callback_array_can_gain_initialized_pointers(self):
        self.exercise('bss-callbacks')

    def test_bss_callback_array_updates_pdb_section_headers(self):
        self.exercise('bss-callbacks', artifact='pdb')

    def test_body_only_edits_reuse_ordered_geometry(self):
        self.exercise('body')

    def test_callback_storage_survives_repeated_growth_and_shrink(self):
        self.exercise('callbacks', steps=48)

    def test_ordered_groups_keep_pdb_and_symbol_records_current(self):
        self.exercise('combined', artifact='pdb')

    def test_bss_only_tls_updates_pdb_section_headers(self):
        self.exercise('bss-template', artifact='pdb')

    def test_archived_ordered_contributors_replay_exact_sources(self):
        self.exercise('combined', archive=True)

    def test_merged_callbacks_use_the_existing_rdata_reserve(self):
        self.exercise('callbacks', steps=24, merge=True)

    def test_renamed_tls_output_can_change_initialized_content(self):
        self.exercise('bss-template', merge='tls')

    def test_renamed_bss_callbacks_gain_initialized_file_backing(self):
        self.exercise('bss-callbacks', merge='crt')

    def test_renamed_callbacks_keep_pdb_section_headers_current(self):
        self.exercise('bss-callbacks', merge='crt', artifact='pdb')

    def test_zero_fill_tls_contributions_grow_and_become_initialized(self):
        self.exercise('bss')

    def test_same_size_tls_zero_fill_transitions_preserve_content_flags(self):
        self.exercise('bss-flat')

    def test_bss_only_tls_can_gain_file_backing(self):
        self.exercise('bss-template')

    def test_clang_tls_replays_section_offsets_and_codeview_records(self):
        self.clang_exercise(False)

    def test_empty_tls_can_materialize_its_first_template(self):
        self.clang_exercise(True)

    def test_new_tls_directory_and_template_can_be_introduced(self):
        self.clang_exercise(2)

    def clang_exercise(self, new):
        for arch in ['i686','x86_64','aarch64']:
            with self.subTest(arch=arch), tempfile.TemporaryDirectory(prefix='bald-clang-tls-') as directory:
                d=Path(directory);(d/'scratch').mkdir();pre='_' if arch=='i686' else '';word='.long' if pre else '.quad'
                def run(args,fresh=False):
                    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                    self.assertEqual(result.returncode,0,result.stderr.decode());return result.stderr.decode()
                def cc(name,text):
                    (d/(name+'.c')).write_text(text);run(['clang','-target',arch+'-pc-windows-msvc','-O1','-g','-gcodeview','-c',name+'.c','-o',name+'.obj'])
                cc('fixed','int helper(void);int entry(void){return helper();}' if new else 'extern __declspec(thread) int foo; extern __declspec(thread) int bar; int entry(void){return foo+bar;}')
                cc('peer','int anchor=0;' if new else '__declspec(thread) int bar=40;')
                metadata=f'.data\n.globl {pre}_tls_index\n{pre}_tls_index:.long 0\n.section .tls,"dw"\n.p2align 4\n.globl tls_start\ntls_start:\n.section .tls$ZZZ,"dw"\n.globl tls_end\ntls_end:\n.section .rdata$tls,"dr"\n.p2align 3\n.globl {pre}_tls_used\n{pre}_tls_used:{word} tls_start,tls_end,{pre}_tls_index,0\n.long 0,0\n'
                metadata+=f'.globl __tls_array\n.set __tls_array,{0x2c if pre else 0x58}\n.section .tls$AAG,"dw"\n.globl __tls_guard,___tls_guard\n__tls_guard:___tls_guard:.byte 1\n.text\n.globl __dyn_tls_on_demand_init,___dyn_tls_on_demand_init\n__dyn_tls_on_demand_init:___dyn_tls_on_demand_init:ret\n'
                if new:metadata=metadata.replace('.section .tls$AAG,"dw"\n.globl __tls_guard,___tls_guard\n__tls_guard:___tls_guard:.byte 1\n','')
                pointer=f'.data\n.p2align 3\n.globl reloc_root\nreloc_root:{word} {pre}entry\n'
                metadata+=pointer
                full_metadata=metadata
                if new==2:metadata=f'.data\n.globl {pre}_tls_index\n{pre}_tls_index:.long 0\n.globl __tls_array\n.set __tls_array,{0x2c if pre else 0x58}\n.text\n.globl __dyn_tls_on_demand_init,___dyn_tls_on_demand_init\n__dyn_tls_on_demand_init:___dyn_tls_on_demand_init:ret\n'+pointer
                (d/'metadata.s').write_text(metadata);run(['clang','-target',arch+'-pc-windows-msvc','-c','metadata.s','-o','metadata.obj'])
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','/debug:full','/pdb:out.pdb','/pdbaltpath:out.pdb','metadata.obj','fixed.obj','edit.obj','peer.obj']
                for step,padding in enumerate([1,40,1024,16,64,1]):
                    if new==2 and step==1:
                        (d/'metadata.s').write_text(full_metadata);run(['clang','-target',arch+'-pc-windows-msvc','-c','metadata.s','-o','metadata.obj'])
                    code=f'__declspec(thread) int foo={100+step}; __declspec(thread) char padding[{padding}];'
                    if new:code='int helper(void){return 140;}' if step==0 else code+' __declspec(thread) int bar=40;int helper(void){return foo+bar;}'
                    cc('edit',code)
                    log=run([BINARY,*flags,'/out:out.exe'])
                    if step:self.assertIn('patch-link:',log,(arch,step,log))
                    run([CONTROL,*['/pdb:scratch/control.pdb' if f.startswith('/pdb:') else f for f in flags],'/out:scratch/control.exe'],True)
                    for name in ['out.exe','scratch/control.exe']:
                        for rebased in [False,True]:
                            result=pe.run(d/name,relocate=rebased);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,140+step,result)
                    dump=subprocess.check_output(['llvm-pdbutil','dump','-globals','out.pdb'],cwd=d,text=True)
                    if not new or step:
                        self.assertIn('S_GTHREAD32',dump,dump)
                        self.assertIn('`foo`',dump,dump);self.assertIn('`bar`',dump,dump)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

    def test_comdat_tls_and_associative_callback_groups(self):
        self.exercise('combined', comdat=True)

    def test_first_callback_array_can_materialize_a_crt_section(self):
        self.exercise('new-callbacks')

    def exercise(self, kind, steps=8, artifact=None, archive=False, merge=False, comdat=False):
        for arch in ['i686','x86_64','aarch64']:
            with self.subTest(arch=arch),tempfile.TemporaryDirectory(prefix='bald-pe-ordered-') as directory:
                d=Path(directory);(d/'scratch').mkdir();x86=arch=='i686';arm=arch=='aarch64';pre='_' if x86 else '';word='.long' if x86 else '.quad';width=4 if x86 else 8
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                stage=0;raw_sources={}
                def asm(name,text):
                    raw_sources[name]=text
                    if kind=='new-callbacks' and stage==0:
                        text=re.sub(r'\.section \.CRT\$XL[^\n]*\n(?:(?!\.section ).)*(?=\.section |\Z)','',text,flags=re.S)
                        text=text.replace(f',callbacks+{width}',',0')
                    if kind=='bss-callbacks' and (name!='edit' or stage==0):
                        def zero_callbacks(match):
                            block=match[0].replace(',"dr"',',"bw"')
                            return re.sub(re.escape(word)+r' [^\n]+',f'.zero {width}',block)
                        text=re.sub(r'\.section \.CRT\$XL[^\n]*\n(?:(?!\.section ).)*(?=\.section |\Z)',zero_callbacks,text,flags=re.S)
                    if comdat:
                        for symbol,section in [(pre+'foo','.tls$M'),(pre+'bar','.tls$N')]:
                            text=text.replace(f'.section {section},"dw"',f'.section {section},"dw",discard,{symbol}')
                        for callback_name,suffix in [('callback_a','XLC'),('callback_b','XLD'),('callback_extra','XLB'),('callback_late','XLY')]:
                            text=text.replace(f'.section .text${callback_name},"xr"',f'.section .text${callback_name},"xr",discard,{pre}{callback_name}')
                            text=text.replace(f'.section .CRT${suffix},"dr"',f'.section .CRT${suffix},"dr",associative,{pre}{callback_name}')
                    if kind=='bss-template' and name=='peer':text=text.replace('.section .tls$N,"dw"','.section .tls$N,"bw"').replace(pre+'bar:.long 40',pre+'bar:.zero 4')
                    (d/(name+'.s')).write_text(text);run(['clang','-target',arch+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
                def callback(name,tag,padding=0):
                    if arm:
                        code=f'cmp w1,#1\nb.ne 1f\nadrp x2,{pre}observed\nldr w0,[x2,:lo12:{pre}observed]\nmov w3,#10\nmul w0,w0,w3\nadd w0,w0,#{tag}\nstr w0,[x2,:lo12:{pre}observed]\n1:ret'
                    else:
                        obs=pre+'observed'+('' if x86 else '(%rip)')
                        code=('cmpl $1,8(%esp)' if x86 else 'cmpl $1,%edx')+f'\njne 1f\nimull $10,{obs},%eax\naddl ${tag},%eax\nmovl %eax,{obs}\n1:'+('retl $12' if x86 else 'ret')
                    return f'.section .text${name},"xr"\n.globl {pre}{name}\n{pre}{name}:\n.rept {padding}\nnop\n.endr\n'+code+'\n'
                if arm:
                    code=f'ldr x2,[x18,#0x58]\nadrp x3,{pre}tls_index\nldr w3,[x3,:lo12:{pre}tls_index]\nldr x2,[x2,x3,lsl #3]\nadrp x3,offsets\nadd x3,x3,:lo12:offsets\nldr w4,[x3]\nldr w0,[x2,x4]\nldr w4,[x3,#4]\nldr w4,[x2,x4]\nadd w0,w0,w4\nadrp x3,{pre}observed\nldr w4,[x3,:lo12:{pre}observed]\nadd w0,w0,w4\nret'
                else:
                    code=('movl %fs:0x2c,%ecx\n' if x86 else 'movq %gs:0x58,%rcx\n')+f'movl {pre}tls_index'+('' if x86 else '(%rip)')+',%edx\n'+('movl (%ecx,%edx,4),%ecx\n' if x86 else 'movq (%rcx,%rdx,8),%rcx\n')+f'.byte 0x8b,0x81\n.secrel32 {pre}foo\n.byte 0x03,0x81\n.secrel32 {pre}bar\naddl {pre}observed'+('' if x86 else '(%rip)')+',%eax\nret'
                asm('fixed',f'.text\n.globl {pre}entry\n{pre}entry:{code}\n.data\n.globl {pre}observed,{pre}tls_index\n{pre}observed:.long 0\n{pre}tls_index:.long 0\n.section .rdata$offsets,"dr"\noffsets:.secrel32 {pre}foo\n.secrel32 {pre}bar\n.section .tls$AAA,"dw"\n.p2align 4\n.globl {pre}tls_start\n{pre}tls_start:\n.section .tls$ZZZ,"dw"\n.globl {pre}tls_end\n{pre}tls_end:\n.section .CRT$XLA,"dr"\n.p2align {2 if x86 else 3}\ncallbacks:{word} 0\n.section .CRT$XLZ,"dr"\n{word} 0\n.section .rdata$tls,"dr"\n.p2align {2 if x86 else 3}\n.globl {pre}_tls_used\n{pre}_tls_used:{word} {pre}tls_start,{pre}tls_end,{pre}tls_index,callbacks+{width}\n.long 0,0\n')
                asm('peer',callback('callback_b',2)+f'.section .tls$N,"dw"\n.p2align 2\n.globl {pre}bar\n{pre}bar:.long 40\n.section .CRT$XLD,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_b\n')
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','fixed.obj','edit.obj','peer.obj']
                if merge:flags+=['/merge:.tls=.renamed' if merge=='tls' else '/merge:.CRT=.renamed' if merge=='crt' else '/merge:.CRT=.rdata']
                if artifact=='pdb':flags+=['/debug:full','/pdb:out.pdb','/pdbaltpath:out.pdb']
                if archive:
                    run(['llvm-ar','rcs','peer.lib','peer.obj'])
                    flags[flags.index('peer.obj')]='peer.lib'
                for step in range(steps):
                    stage=step
                    if kind=='new-callbacks' and step==1:
                        asm('fixed',raw_sources['fixed']);asm('peer',raw_sources['peer'])
                    extra=kind in ['combined','callbacks','new-callbacks'] and step%3==1;late=kind in ['combined','callbacks','new-callbacks'] and step%3==2
                    extra_tls=kind in ['combined','tls'] and step%3==1
                    tls_step=step if kind in ['combined','tls','bss','bss-template'] else 0
                    callback_step=step if kind not in ['tls','bss-flat','bss-callbacks'] else 0
                    text=callback('callback_a',callback_step+1,callback_step*8)+callback('callback_extra',8)+callback('callback_late',9)
                    text+=f'.section .tls$M,"dw"\n.p2align {2+tls_step%3}\n.globl {pre}foo\n{pre}foo:.long {100+step}\n.zero {8*(tls_step%4)}\n.section .CRT$XLC,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_a\n'
                    if extra_tls:text+='.section .tls$L,"dw"\n.long 7\n'
                    if extra:text+=f'.section .CRT$XLB,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_extra\n'
                    if late:text+=f'.section .CRT$XLY,"dr"\n.p2align {2 if x86 else 3}\n{word} {pre}callback_late\n'
                    zero_tls=kind in ['bss','bss-template','bss-flat'] and step%2==0
                    if zero_tls:text=text.replace('.section .tls$M,"dw"','.section .tls$M,"bw"').replace(pre+'foo:.long '+str(100+step),pre+'foo:.zero 4')
                    asm('edit',text)
                    log=run([BINARY,*flags,'/out:out.exe'])
                    if step:self.assertIn('patch-link:',log,(arch,step,log))
                    if artifact=='pdb':
                        image=pe.parse((d/'out.exe').read_bytes())
                        def read_rva(rva,size):
                            for section in image.sections:
                                if section.rva<=rva and rva+size<=section.rva+len(section.raw):return section.raw[rva-section.rva:rva-section.rva+size]
                            self.fail(('unmapped metadata',rva,size))
                        dump=subprocess.check_output(['llvm-pdbutil','dump','-summary','-publics','out.pdb'],cwd=d,text=True)
                        publics={name:(int(segment),int(offset)) for name,segment,offset in re.findall(r'S_PUB32[^\n]*`([^`]+)`\s+flags[^\n]*addr = ([0-9]+):([0-9]+)',dump)}
                        for name,expected in [(pre+'foo',0 if zero_tls else 100+step),(pre+'bar',0 if kind=='bss-template' else 40)]:
                            segment,offset=publics[name];section=image.sections[segment-1]
                            value=section.raw[offset:offset+4] if offset+4<=len(section.raw) else bytes(4)
                            self.assertEqual(int.from_bytes(value,'little'),expected,(name,segment,offset))
                        section_dump=subprocess.check_output(['llvm-pdbutil','dump','-section-headers','out.pdb'],cwd=d,text=True)
                        pdb_sections=re.findall(r'SECTION HEADER #([0-9]+)\s+[^\n]+ name\s+([A-Fa-f0-9]+) virtual size\s+([A-Fa-f0-9]+) virtual address\s+([A-Fa-f0-9]+) size of raw data\s+([A-Fa-f0-9]+) file pointer to raw data',section_dump)
                        raw=(d/'out.exe').read_bytes();pe_at=struct.unpack_from('<I',raw,0x3c)[0]
                        section_at=pe_at+24+struct.unpack_from('<H',raw,pe_at+20)[0]
                        self.assertEqual(len(pdb_sections),len(image.sections),section_dump)
                        for index,*fields in pdb_sections:
                            self.assertEqual(tuple(int(f,16) for f in fields),struct.unpack_from('<IIII',raw,section_at+(int(index)-1)*40+8))
                        debug,size=image.directory(6)
                        for at in range(0,size,28):
                            record=read_rva(debug+at,28)
                            if struct.unpack_from('<I',record,12)[0]==2:
                                length,rva,pointer=struct.unpack_from('<III',record,16)
                                cv=read_rva(rva,length);self.assertEqual(cv,(d/'out.exe').read_bytes()[pointer:pointer+length])
                                self.assertEqual(str(uuid.UUID(bytes_le=cv[4:20])).upper(),re.search(r'GUID: \{([^}]+)\}',dump)[1])
                                self.assertEqual(struct.unpack_from('<I',cv,20)[0],int(re.search(r'Age: ([0-9]+)',dump)[1]))
                    fresh_flags=['/pdb:scratch/control.pdb' if f.startswith('/pdb:') else f for f in flags]
                    run([CONTROL,*fresh_flags,'/out:scratch/control.exe'],True)
                    tags=([8] if extra else [])+[callback_step+1,2]+([9] if late else [])
                    if kind=='new-callbacks' and step==0:tags=[]
                    if kind=='bss-callbacks':tags=[] if step==0 else [1]
                    value=0
                    for tag in tags:value=value*10+tag
                    for path in [d/'out.exe',d/'scratch/control.exe']:
                        for rebased in [False,True]:
                            result=pe.run(path,relocate=rebased);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,(0 if zero_tls else 100+step)+(0 if kind=='bss-template' else 40)+value,result)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

if __name__=='__main__':unittest.main()
