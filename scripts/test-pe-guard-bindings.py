#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Canonical guard bindings and exact contributor retirement across patches."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script
pe = load_script('pe-emulate.py')
BINARY = str(Path(sys.argv.pop(1)).resolve())
CONTROL = str(Path(sys.argv.pop(1)).resolve())


def body(image, rva, length):
    section = next(s for s in image.sections if s.rva <= rva and rva+length <= s.rva+len(s.raw))
    return section.raw[rva-section.rva:rva-section.rva+length]


def symbols(path):
    data = path.read_bytes(); at = struct.unpack_from('<I', data, 0x3c)[0]
    pointer, count = struct.unpack_from('<II', data, at+12)
    header = at+24+struct.unpack_from('<H', data, at+20)[0]
    rvas = [struct.unpack_from('<I', data, header+i*40+12)[0] for i in range(struct.unpack_from('<H', data, at+6)[0])]
    strings = data[pointer+count*18:]; result = {}; i = 0
    while i < count:
        row = data[pointer+i*18:pointer+(i+1)*18]
        name = row[:8].rstrip(b'\0') if row[:4] != b'\0'*4 else strings[struct.unpack_from('<I', row, 4)[0]:].split(b'\0')[0]
        value, section = struct.unpack_from('<Ih', row, 8)
        if section > 0: result[name.decode()] = rvas[section-1]+value
        i += 1+row[17]
    return result


def import_slot(image,wanted):
    rva,size = image.directory(1)
    width = image.pointer; fmt = '<Q' if width == 8 else '<I'
    for n in range(size//20):
        lookup,_,_,_,iat = struct.unpack('<IIIII',body(image,rva+20*n,20))
        if iat == 0:break
        for i in range(4096):
            entry = struct.unpack(fmt,body(image,(lookup or iat)+i*width,width))[0]
            if entry == 0:break
            if entry & (1<<(8*width-1)):continue
            text = bytearray(); at = entry+2
            while (byte := body(image,at,1)[0]) != 0:text.append(byte); at += 1
            if text.decode() == wanted:return iat+i*width
    rva,size = image.directory(13)
    for n in range(size//32):
        desc = struct.unpack('<8I',body(image,rva+32*n,32))
        if desc[0] == 0:break
        for i in range(4096):
            entry = struct.unpack(fmt,body(image,desc[4]+i*width,width))[0]
            if entry == 0:break
            text = bytearray(); at = entry+2
            while (byte := body(image,at,1)[0]) != 0:text.append(byte);at+=1
            if text.decode() == wanted:return desc[3]+i*width
    raise AssertionError('missing imported address slot '+wanted)


def implementation(image, rva):
    for _ in range(16):
        code = body(image,rva,4 if image.machine == 0xaa64 else 5)
        if image.machine == 0xaa64:
            word = struct.unpack('<I',code)[0]
            if word & 0xfc000000 != 0x14000000:return rva
            offset = (word & 0x03ffffff) << 2
            if offset & (1<<27):offset -= 1<<28
            rva += offset
        elif code[0] == 0xe9:rva += 5+struct.unpack_from('<i',code,1)[0]
        else:return rva
    raise AssertionError('cyclic entry thunk')


class GuardBindings(unittest.TestCase):
    def exercise(self, shared=False, custom=False, fixed_config=False, imports=False, hints_only=False, shared_iat=False, synthetic_iat=None, instrumented=True, delayed=False, original=False):
        for target in ['i686', 'x86_64', 'aarch64']:
            with self.subTest(target=target, shared=shared, custom=custom), tempfile.TemporaryDirectory(prefix='bald-guard-bindings-') as directory:
                d = Path(directory); (d/'scratch').mkdir()
                x86 = target == 'i686'; arm = target == 'aarch64'; prefix = '_' if x86 else ''
                width = 4 if x86 else 8; word = '.long' if x86 else '.quad'; fmt = '<I' if x86 else '<Q'
                tags = ['fids', 'iat', 'longjmp', 'eh_cont']
                names = [(prefix+'__guard_'+tag+'_table', prefix+'__guard_'+tag+'_count') for tag in tags]
                fields = [0x50, 0x68, 0x70, 0xa4] if x86 else [0x80, 0xa0, 0xb0, 0x108]

                def run(args, fresh=False):
                    r = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1', DEBUGINFOD_URLS=''), capture_output=True, timeout=90)
                    self.assertEqual(r.returncode, 0, r.stderr.decode(errors='replace')); return r.stderr.decode(errors='replace')

                def asm(name, code):
                    (d/(name+'.s')).write_text('.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,'+('0x4801' if instrumented else '1')+'\n'+code)
                    run(['clang', '-target', target+'-pc-windows-msvc', '-c', name+'.s', '-o', name+'.obj'])

                observer = prefix+'observed'; fn = prefix+'target_0'; imported = '__imp_'+prefix+'GetLastError'
                entry = (f'stp x29,x30,[sp,#-16]!\nbl {fn}\nldp x29,x30,[sp],#16\nadrp x1,{observer}\nadd x1,x1,:lo12:{observer}\nldr w1,[x1,#{width}]\nadd w0,w0,w1\nret' if arm else
                         f'call {fn}\naddl {observer}+{width},%eax\nret' if x86 else
                         f'subq $40,%rsp\ncall {fn}\naddq $40,%rsp\naddl {observer}+{width}(%rip),%eax\nret')
                asm('fixed', f'.text\n.def {prefix}entry; .scl 2; .type 32; .endef\n.globl {prefix}entry\n{prefix}entry:{entry}\n.data\n.p2align 3\n.globl {observer}\n{observer}:\n'+''.join(f'{word} {table},{count}\n' for table,count in names))
                if original:
                    asm('original',f'.data\n.p2align 3\n.globl {prefix}__guard_eh_cont_table,{prefix}original_table\n{prefix}__guard_eh_cont_table:\n{prefix}original_table:{word} 42\n')
                if delayed:
                    helper = '___delayLoadHelper2@8' if x86 else '__delayLoadHelper2'
                    asm('helper',f'.text\n.globl {helper}\n{helper}:ret\n')
                asm('shared', f'.globl {imported}\n.section .giats$y,"dr"\n.symidx {imported}\n' if shared_iat else f'.globl {fn}\n.section .gfids$y,"dr"\n.symidx {fn}\n' if shared else '.data\n.long 0\n')
                flags = ['--no-fork', '--threads=1', '--stats', '/incremental', '/nodefaultlib', '/entry:entry', '/subsystem:console', '/safeseh:no', '/opt:noref', '/debug:symtab', '/guard:cf', '/guard:longjmp', '/guard:ehcont', 'fixed.obj', 'edit.obj', 'config.obj', 'shared.obj']
                if original:flags+=['original.obj']
                if delayed:flags+=['/delayload:kernel32.dll','helper.obj']
                if imports:
                    (d/'kernel32.def').write_text('LIBRARY kernel32.dll\nEXPORTS\n GetLastError\n')
                    run(['llvm-dlltool','-m','i386' if x86 else 'arm64' if arm else 'i386:x86-64','-d','kernel32.def','-l','kernel32.lib'])
                    flags.append('kernel32.lib')
                selections = [[0], [0,1,2], [0,1,2], [], [], [1,3,4], [1,3,4], [1,3,4], [0]]
                for step, selected in enumerate(selections):
                    config_step = 0 if fixed_config else step
                    text = ''
                    for i in range(6):
                        name = prefix+f'target_{i}'
                        text += f'.section .text$t{i},"xr"\n.def {name}; .scl 2; .type 32; .endef\n.globl {name}\n{name}:\n'
                        text += (f'mov w0,#{step+7}\n' if arm else f'movl ${step+7},%eax\n') if i == 0 else ''
                        text += (f'.rept {step*16}\nnop\n.endr\n' if i == 0 else '')+'ret\n'
                    text += '.section .gfids$y,"dr"\n'+''.join(f'.symidx {prefix}target_{i}\n' for i in selected)
                    text += '.section .gljmp$y,"dr"\n'+''.join(f'.symidx {prefix}target_{i}\n' for i in selected[::2])
                    text += '.section .gehcont$y,"dr"\n'+''.join(f'.symidx {prefix}target_{i}\n' for i in selected[1::2])
                    if imports and not shared_iat and step%2:
                        text+=f'.globl {imported}\n.section .giats$y,"dr"\n.symidx {imported}\n'
                    if imports and not hints_only and (step or delayed):text+=f'.globl {imported}\n.data\n.p2align 3\n{word} {imported}\n'
                    if synthetic_iat:
                        symbol=prefix+'__guard_'+synthetic_iat+'_table'
                        text+=f'.globl {symbol}\n.section .giats$y,"dr"\n.symidx {symbol}\n'
                    asm('edit', text)
                    present = custom or fixed_config or step not in [4,5]
                    size = 32 if config_step == 6 and not custom else (0xc0 if x86 else 0x140)+(16 if config_step == 2 else 0)
                    config = '.data\n.long 0\n'
                    if present:
                        items = {0:(4,str(size)), (0x58 if x86 else 0x90):(4,prefix+'__guard_flags'+('+0x10000000' if custom else ''))}
                        for i, ((table,count),field) in enumerate(zip(names,fields)):
                            items[field] = (width, 'custom_table' if custom and i == 0 else table)
                            items[field+width] = (width, '1' if custom and i == 0 else count)
                        config += f'.section .rdata$config,"dr"\n.p2align 3\n.zero {8*(config_step%3)}\n.globl {prefix}_load_config_used\n{prefix}_load_config_used:\n'
                        at = 0
                        for offset,(n,value) in sorted(items.items()):
                            config += f'.zero {offset-at}\n'+('.long' if n == 4 else '.quad')+f' {value}\n'; at = offset+n
                        config += f'.zero {max(size,0xc0 if x86 else 0x140)-at}\n'
                        if custom:config += f'.section .rdata$custom,"dr"\ncustom_table:.rva {prefix}target_5\n.byte {step&3}\n'
                    asm('config', config)
                    log = run([BINARY, *flags, '/out:out.exe'])
                    if step:self.assertIn('patch-link:', log, (step,log))
                    fresh = run([CONTROL, *flags, '/out:scratch/control.exe'], True)
                    diagnostic = lambda log:[s.split('warning:',1)[1] for s in log.splitlines() if 'warning:' in s and 'load_config_used' in s]
                    self.assertEqual(diagnostic(log), diagnostic(fresh))
                    # i386 REL32 calls do not take a function's address, as
                    # the current full linker and independent LLD oracle agree.
                    wanted = ({prefix+'entry', *[prefix+f'target_{i}' for i in selected], *([fn] if shared else [])}
                              if instrumented else {prefix+'entry', *([] if x86 else [fn])})
                    iat_live = imports and not hints_only and instrumented and (step > 0 if shared_iat else step%2)
                    for path in [d/'out.exe', d/'scratch/control.exe']:
                        image = pe.parse(path.read_bytes()); syms = symbols(path)
                        observed = body(image, syms[observer], width*8)
                        if iat_live:
                            try:syms[imported] = import_slot(image,'GetLastError')
                            except AssertionError as error:raise AssertionError((path,image.directory(1),error)) from error
                        for kind in range(4):
                            table, count = struct.unpack_from('<II' if x86 else '<QQ', observed, kind*2*width)
                            values = list(struct.unpack('<'+'I'*count, body(image,table-image.image_base,count*4))) if count else []
                            expected = wanted if kind == 0 else set() if kind == 1 else {prefix+f'target_{i}' for i in selected[::2 if kind == 2 else 1]}
                            if kind == 1 and iat_live:expected = {imported}
                            if kind == 3:expected = {prefix+f'target_{i}' for i in selected[1::2]}
                            if not instrumented and kind != 0:expected = set()
                            self.assertTrue(all(any(section.rva <= value < section.rva+len(section.raw) for section in image.sections) for value in values),(path,kind,step,values))
                            self.assertEqual(values,sorted(set(values)))
                            wanted_rvas = sorted(syms[name] for name in expected)
                            if kind == 0 and delayed and iat_live:
                                load = struct.unpack(fmt,body(image,syms[imported],width))[0]-image.image_base
                                wanted_rvas.append(load);wanted_rvas.sort()
                            if kind == 1 and original:wanted_rvas.append(syms[prefix+'original_table']);wanted_rvas.sort()
                            if kind == 1 and synthetic_iat == 'fids':wanted_rvas.append(struct.unpack_from(fmt,observed,0)[0]-image.image_base);wanted_rvas.sort()
                            self.assertEqual(sorted(implementation(image,rva) if kind != 1 else rva for rva in values), wanted_rvas, (path,kind,step,values,expected))
                        rva, extent = image.directory(10)
                        self.assertEqual((rva != 0,extent), (present,size if present else 0))
                        if present:
                            for kind,field in enumerate(fields):
                                if field+2*width <= size and not (custom and kind == 0):
                                    self.assertEqual(body(image,rva+field,2*width),observed[kind*2*width:(kind+1)*2*width])
                        if custom:
                            pointer,count = struct.unpack('<II' if x86 else '<QQ', body(image,rva+fields[0],width*2))
                            self.assertEqual(count,1)
                            row = body(image,pointer-image.image_base,5)
                            self.assertEqual(struct.unpack_from('<I',row)[0],syms[prefix+'target_5']); self.assertEqual(row[4],step&3)
                        for rebased in [False,True]:
                            result = pe.run(path,relocate=rebased)
                            self.assertIsNone(result.fault,result); self.assertEqual(result.exit_code,step+7+len(wanted)+int(delayed and iat_live),result)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

    def contributor_transfer(self,rollback):
        for target in ['i686','x86_64','aarch64']:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-guard-rollback-') as directory:
                d=Path(directory);(d/'scratch').mkdir();x86=target=='i686';arm=target=='aarch64';prefix='_' if x86 else '';word='.long' if x86 else '.quad'
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text('.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,0x801\n'+text)
                    run(['clang','-target',target+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
                asm('fixed',f'.text\n.def {prefix}entry; .scl 2; .type 32; .endef\n.globl {prefix}entry,{prefix}target\n{prefix}entry:'+('mov w0,#7' if arm else 'movl $7,%eax')+f'\nret\n{prefix}target:ret\n')
                def contributor(name,active):asm(name,f'.globl {prefix}target\n.data\n.long 0\n.section .gfids$y,"dr"\n'+(f'.symidx {prefix}target\n' if active else ''))
                def count(path):
                    image=pe.parse(path.read_bytes());rva,_=image.directory(10)
                    return struct.unpack('<I' if x86 else '<Q',body(image,rva+(0x54 if x86 else 0x88),4 if x86 else 8))[0]
                asm('config',f'.section .rdata$config,"dr"\n.p2align 3\n.globl {prefix}_load_config_used\n{prefix}_load_config_used:.long {0x5c if x86 else 0x98}\n.zero {0x4c if x86 else 0x7c}\n{word} {prefix}__guard_fids_table,{prefix}__guard_fids_count\n.long {prefix}__guard_flags\n'+('' if x86 else '.zero 4\n'))
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','/timestamp:0','/guard:cf','fixed.obj','a.obj','b.obj','config.obj']
                contributor('a',True);contributor('b',False)
                run([BINARY,*flags,'/out:out.exe']);self.assertEqual(count(d/'out.exe'),2)
                initial=(d/'out.exe').read_bytes();old=(d/'cache.pe-incr').read_bytes()
                contributor('a',False);contributor('b',True)
                self.assertIn('patch-link:',run([BINARY,*flags,'/out:out.exe']))
                self.assertEqual(initial,(d/'out.exe').read_bytes())
                # The output is identical; only the committed contributor proof
                # distinguishes these two incremental updates.
                if rollback:
                    (d/'cache.pe-incr').write_bytes(old)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))
                contributor('b',False)
                log=run([BINARY,*flags,'/out:out.exe'])
                if rollback:self.assertNotIn('patch-link:',log);self.assertIn('committed PE update',log)
                else:self.assertIn('patch-link:',log)
                run([CONTROL,*flags,'/out:scratch/control.exe'],True)
                self.assertEqual(count(d/'out.exe'),1);self.assertEqual(count(d/'scratch/control.exe'),1)
                self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

    def test_stale_state_after_byte_identical_contributor_transfer(self):self.contributor_transfer(True)
    def test_retirement_when_target_provider_is_unchanged(self):self.contributor_transfer(False)
    def test_unchanged_unresolved_hint_becomes_live(self):self.exercise(imports=True,shared_iat=True)
    def test_synthetic_metadata_obeys_full_resolution_order(self):self.exercise(synthetic_iat='fids')
    def test_forward_synthetic_metadata_stays_unresolved(self):self.exercise(synthetic_iat='eh_cont')
    def test_self_synthetic_metadata_does_not_create_a_target(self):self.exercise(imports=True,synthetic_iat='iat')
    def test_uninstrumented_iat_references_are_not_call_targets(self):self.exercise(imports=True,instrumented=False)

    def test_instrumentation_flags_without_guard_policy(self):
        for target in ['i686','x86_64','aarch64']:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-guard-flags-') as directory:
                d=Path(directory);(d/'scratch').mkdir();x86=target=='i686';arm=target=='aarch64';pre='_' if x86 else ''
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',target+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
                code=f'adrp x1,{pre}observed\nldr w0,[x1,:lo12:{pre}observed]\nret' if arm else f'movl {pre}observed'+('' if x86 else '(%rip)')+',%eax\nret'
                asm('fixed',f'.text\n.globl {pre}entry\n{pre}entry:{code}\n.data\n.globl {pre}observed\n{pre}observed:.long {pre}__guard_flags\n'+('.long' if x86 else '.quad')+f' {pre}entry\n')
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','fixed.obj','edit.obj']
                for step,active in enumerate([False,True,True,False,True,False]):
                    asm('edit',f'.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,{0x801 if active else 1}\n.data\n.long {step}\n')
                    log=run([BINARY,*flags,'/out:out.exe'])
                    if step:self.assertIn('patch-link:',log)
                    if step == 0:
                        self.assertFalse((d/'cache.pe-outputs').exists())
                        (d/'cache.pe-outputs').write_bytes(b'irrelevant old artifact proof')
                    else:self.assertEqual((d/'cache.pe-outputs').read_bytes(),b'irrelevant old artifact proof')
                    run([CONTROL,*flags,'/out:scratch/control.exe'],True)
                    for path in [d/'out.exe',d/'scratch/control.exe']:
                        for rebased in [False,True]:
                            result=pe.run(path,relocate=rebased);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,0x100 if active else 0,result)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

    def test_safeseh_tables_and_no_seh_header_transitions(self):
        with tempfile.TemporaryDirectory(prefix='bald-safeseh-bindings-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
            def asm(name,text):
                (d/(name+'.s')).write_text('.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,1\n'+text)
                run(['clang','-target','i686-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
            asm('fixed','.text\n.globl _entry\n_entry:movl _observed+4,%eax\naddl $7,%eax\nret\n.data\n.globl _observed\n_observed:.long ___safe_se_handler_table,___safe_se_handler_count\n')
            flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh','/opt:noref','/debug:symtab','fixed.obj','edit.obj','config.obj']
            for step,selected in enumerate([[],[0,1,2],[0],[],[1,3],[1,3],[]]):
                text=''
                for i in range(4):text+=f'.section .text$h{i},"xr"\n.def _handler_{i}; .scl 2; .type 32; .endef\n.globl _handler_{i}\n_handler_{i}:.rept {step*8}\nnop\n.endr\nret\n'
                text+='.section .sxdata,"dr"\n'+''.join(f'.symidx _handler_{i}\n' for i in selected)
                asm('edit',text)
                present=step not in [3,4]
                asm('config', f'.section .rdata$config,"dr"\n.p2align 3\n.zero {step%3*8}\n.globl __load_config_used\n__load_config_used:.long 0x50\n.zero 0x3c\n.long ___safe_se_handler_table,___safe_se_handler_count\n.zero 8\n' if present else '.data\n.long 0\n')
                log=run([BINARY,*flags,'/out:out.exe'])
                if step:self.assertIn('patch-link:',log,(step,log))
                run([CONTROL,*flags,'/out:scratch/control.exe'],True)
                for path in [d/'out.exe',d/'scratch/control.exe']:
                    image=pe.parse(path.read_bytes());syms=symbols(path)
                    self.assertEqual(bool(image.dll_characteristics&0x400),not selected or not present)
                    table,count=struct.unpack('<II',body(image,syms['_observed'],8))
                    self.assertEqual(count,len(selected))
                    values=list(struct.unpack('<'+'I'*count,body(image,table-image.image_base,count*4))) if count else []
                    self.assertEqual(sorted(implementation(image,rva) for rva in values),sorted(syms[f'_handler_{i}'] for i in selected))
                    for relocated in [False,True]:
                        result=pe.run(path,relocate=relocated);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,7+len(selected),result)
                self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

    def test_input_definition_before_future_generated_table(self):self.exercise(synthetic_iat='eh_cont',original=True)
    def test_delayed_iat_derived_targets(self):self.exercise(imports=True,delayed=True)
    def test_new_iat_and_guard_binding_updates(self):self.exercise(imports=True)
    def test_metadata_hints_do_not_introduce_unused_imports(self):self.exercise(imports=True,hints_only=True)
    def test_unchanged_config_and_nonconfig_consumers(self):self.exercise(fixed_config=True)
    def test_configuration_and_generated_binding_replay(self):self.exercise()
    def test_unchanged_contributors_survive_retirement(self):self.exercise(True)
    def test_custom_stride_and_suppression_remain_source_owned(self):self.exercise(custom=True)


if __name__ == '__main__':unittest.main()
