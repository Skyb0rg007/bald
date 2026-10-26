#!/usr/bin/env python3
"""F327 complete-link symbol/native/fresh-retained oracle for OVERLAY."""
import argparse
import gzip
import json
import os
import struct
from pathlib import Path
import subprocess
import tempfile
from correctness_section_support import digest, facts, write_report, tool_records, valid_loads, execute_consumer


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--qemu-i386', type=Path)
    ap.add_argument('--source', required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--bits', type=int, nargs='+', default=[32, 64])
    ap.add_argument('--routes', nargs='+', default=['direct', 'include', 'positional', 'multiple'])
    ap.add_argument('--kinds', nargs='+', default=['final', 'partial', 'shared'])
    ap.add_argument('--retained', action='store_true')
    a = ap.parse_args()
    rows, mismatches = [], []
    with tempfile.TemporaryDirectory(prefix='bald-overlay-symbols-') as directory:
        work = Path(directory)
        refs = {'gnu': Path('/usr/bin/ld'), 'lld': a.lld.absolute()}
        links = {}
        for mode, name in [('gnu','ld'),('lld','ld.lld')]:
            links[mode]=work/name;links[mode].symlink_to(a.bald.resolve())
        def run(argv, cache='off'):
            argv=list(map(str,argv));r=subprocess.run(argv,cwd=work,capture_output=True,timeout=60,env={**os.environ,'BALD_CACHE':cache})
            return dict(command=argv,status=r.returncode,stdout=r.stdout.decode(errors='backslashreplace'),stderr=r.stderr.decode(errors='backslashreplace'))
        data = '.section .ov1,"a"\n.byte 1,2,3\n.section .ov2,"a"\n.byte 4,5\n'
        symbols = ['__load_start_one','__load_stop_one','__load_start_two','__load_stop_two']
        for bits in a.bits:
            scenarios=[(s,False) for s in symbols + ['__load_start_onea','__load_stop_onea']] + [(s,True) for s in ['__load_start_onea','__load_stop_onea']]
            for symbol, split in scenarios:
                collisions = symbol.endswith('onea')
                for use in ['weak','strong','none','defined-only','script-reference','script-before','script-after','object-strong','object-weak','defsym','provide-before','provide-between','provide-after','hidden-provide-after']:
                    names = ('.one.a', '.onea') if collisions else ('.one','.two')
                    overlay = 'OVERLAY 0x500000 : AT(0x800000) { '+names[0]+' { *(.ov1) } '+names[1]+' { *(.ov2) } } '
                    if use=='provide-between' and not split:continue
                    one = 'OVERLAY 0x500000 : AT(0x800000) { '+names[0]+' { *(.ov1) } } '
                    two = 'OVERLAY 0x600000 : AT(0x900000) { '+names[1]+' { *(.ov2) } } '
                    middle='PROVIDE('+symbol+' = 0x1234); ' if use=='provide-between' else ''
                    if split:overlay=one+middle+two
                    pre = symbol+' = 0x1234; ' if use=='script-before' else ''
                    if use=='provide-before':pre='PROVIDE('+symbol+' = 0x1234); '
                    post = symbol+' = 0x1234; ' if use=='script-after' else ''
                    if use in ['provide-after','hidden-provide-after']:
                        post+=('PROVIDE_HIDDEN' if use=='hidden-provide-after' else 'PROVIDE')+'('+symbol+' = 0x1234); '
                    if use=='defined-only':post += 'check = DEFINED('+symbol+'); '
                    if use=='script-reference':post += 'check = '+symbol+'; '
                    script = pre+'SECTIONS { . = 0x400000; .text : { *(.text) } '+overlay+post+' }'
                    if use in ['weak','strong','script-before','script-after','object-strong','object-weak','defsym','provide-before','provide-between','provide-after','hidden-provide-after']:
                        weak = '.weak '+symbol+'\n' if use=='weak' else ''
                        binding = '.weak' if use=='object-weak' else '.globl'
                        definition = binding+' '+symbol+'\n.set '+symbol+',0x1234\n' if use in ['object-strong','object-weak'] else ''
                        if bits==64:
                            code = f'mov ${symbol},%rax; test %rax,%rax; mov $7,%edi; mov $9,%edx; cmovz %edx,%edi; mov $60,%eax; syscall'
                        else:
                            code = f'mov ${symbol},%eax; test %eax,%eax; mov $7,%ebx; mov $9,%edx; cmovz %edx,%ebx; mov $1,%eax; int $0x80'
                    else:
                        weak=definition='';code='mov $60,%eax; mov $7,%edi; syscall' if bits==64 else 'mov $1,%eax; mov $7,%ebx; int $0x80'
                    # DSO uses a data pointer relocation; absolute instruction immediates
                    # have a separate PIC restriction and cannot test these names.
                    normal = '.globl _start\n'+weak+definition+'.text\n_start: '+code+'\n'+data
                    for kind in a.kinds:
                        assembly = normal
                        if kind=='shared':
                            weak = '.weak '+symbol+'\n' if use=='weak' else ''
                            reference = '.data\n.pointer: '+('.quad ' if bits==64 else '.long ')+symbol+'\n' if use in ['weak','strong','script-before','script-after','object-strong','object-weak','defsym','provide-before','provide-between','provide-after','hidden-provide-after'] else ''
                            assembly='.globl _start\n'+weak+definition+'.text\n_start: ret\n'+data+reference
                        (work/'entry.s').write_text(assembly)
                        built=run(['clang','-m'+str(bits),'-c','entry.s','-o','entry.o']);assert built['status']==0,built
                        for mode, ref in refs.items():
                            for route in a.routes:
                                (work/'fragment.ld').write_text(script)
                                (work/'layout.ld').write_text('INCLUDE fragment.ld\n' if route=='include' else script)
                                common=['-m','elf_x86_64' if bits==64 else 'elf_i386']
                                if kind=='partial':common+=['-r']
                                if kind=='shared':common+=['-shared']
                                if use=='defsym':common+=['--defsym='+symbol+'=0x1234']
                                if route=='multiple':
                                    first=pre+'SECTIONS { . = 0x400000; .text : { *(.text) } '+(one if split else '')+' }'
                                    last='SECTIONS { '+(middle+two if split else overlay)+post+' }'
                                    (work/'first.ld').write_text(first);(work/'last.ld').write_text(last)
                                    common+=['-T','first.ld','-T','last.ld']
                                else:common+=['layout.ld'] if route=='positional' else ['-T','layout.ld']
                                common+=['entry.o','-o']
                                row=dict(bits=bits,kind=kind,use=use,symbol=symbol,split_groups=split,mode=mode,route=route,assembly=assembly,script=script,parts=[first,last] if route=='multiple' else None)
                                valid={}
                                for label, exe in [('reference',ref),('candidate',links[mode])]:
                                    out=work/label;out.unlink(missing_ok=True)
                                    result=run([exe,*(['--no-fork','--threads=1'] if label=='candidate' else []),*(['--incremental'] if label=='candidate' and a.retained and kind=='final' else []),*common,out]);valid[label]=result['status']==0
                                    assert out.exists()==valid[label],(row,result)
                                    if valid[label]:
                                        result['sha256']=digest(out);result['facts']=facts(out);valid_loads(result['facts'])
                                        if kind=='final' and use not in ['none','defined-only','script-reference']:
                                            codebytes=bytes.fromhex(result['facts']['sections']['.text']['bytes'])
                                            offset=3 if bits==64 else 1
                                            assert codebytes.startswith(bytes.fromhex('48c7c0') if bits==64 else b'\xb8'),(row,result)
                                            immediate=struct.unpack_from('<I',codebytes,offset)[0]
                                            symbolic=result['facts']['symbols'].get(symbol,{'value':0})['value'] & 0xffffffff
                                            assert immediate==symbolic,(row,result)
                                            result['relocated_immediate']=immediate
                                        if kind=='final':
                                            result['native']=execute_consumer(out, bits, a.qemu_i386, run);assert result['native']['status'] in [7,9],(row,result)
                                        if kind=='partial' and use=='hidden-provide-after':
                                            # Re-link through the independent reference: localizing
                                            # a script symbol must remap every relocation index.
                                            final=work/(label+'-roundtrip')
                                            result['roundtrip']=run([ref,'-m','elf_x86_64' if bits==64 else 'elf_i386','-e','_start',out,'-o',final])
                                            assert result['roundtrip']['status']==0,(row,result)
                                            result['roundtrip_native']=execute_consumer(final, bits, a.qemu_i386, run)
                                            assert result['roundtrip_native']['status']==7,(row,result)
                                    else:assert result['stderr'],(row,result)
                                    row[label]=result
                                row['matches']=valid['candidate']==valid['reference']
                                if all(valid.values()):
                                    for name in [symbol,'check']:
                                        want=row['reference']['facts']['symbols'].get(name)
                                        got=row['candidate']['facts']['symbols'].get(name)
                                        # Unused symbols may be omitted by both tools.
                                        if want is not None or got is not None:
                                            w=(want['value'],want['index']==0,want['index']==0xfff1,want['binding'],want['visibility']) if want else None
                                            g=(got['value'],got['index']==0,got['index']==0xfff1,got['binding'],got['visibility']) if got else None
                                            if w!=g:row['matches']=False;row.setdefault('symbol_differences',[]).append(dict(name=name,reference=want,candidate=got))
                                    if kind=='final':row['matches'] &= row['reference']['native']['status']==row['candidate']['native']['status']
                                if a.retained:
                                    fresh=(work/'candidate').read_bytes() if valid['candidate'] else None
                                    result=run([links[mode],'--no-fork','--threads=1',*(['--incremental'] if kind=='final' else []),*common,'candidate'],str(work/'cache'))
                                    assert (result['status']==0)==valid['reference'],(row,result)
                                    if valid['reference']:
                                        assert (work/'candidate').read_bytes()==fresh,(row,result)
                                        result['fresh_identical']=True
                                    else:assert not(work/'candidate').exists(),(row,result)
                                    row['retained']=result
                                if not row['matches']:mismatches.append(dict(bits=bits,kind=kind,use=use,symbol=symbol,mode=mode,route=route))
                                rows.append(row)
    report=dict(source=a.source,candidate_sha256=digest(a.bald),references=tool_records(refs, a.qemu_i386),pairs=len(rows),mismatches=mismatches,rows=rows)
    write_report(a.output, report)
    print(dict(pairs=len(rows),mismatches=len(mismatches)))
    assert not mismatches,mismatches[:20]


if __name__=='__main__':main()
