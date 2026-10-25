#!/usr/bin/env python3
"""Full PE DEF identity, import-library and retained/fresh regressions."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from correctness_pe_image import Pe
from reference_lld import reference_lld


def coff(path, definitions, imported=None):
    """Produce byte-named COFF symbols without an assembler's quote syntax."""
    strings = bytearray(b'\0\0\0\0')
    symbols = bytearray()
    code = bytearray()
    for name in definitions:
        offset = len(strings)
        strings += name.encode() + b'\0'
        symbols += struct.pack('<II IhHBB', 0, offset, len(code), 1, 0x20, 2, 0)
        code += b'\x31\xc0\xc3' if imported is None else b'\xff\x15\0\0\0\0\xc3'
    relocation = b''
    if imported is not None:
        offset = len(strings)
        strings += imported.encode() + b'\0'
        symbols += struct.pack('<II IhHBB', 0, offset, 0, 0, 0, 2, 0)
        relocation = struct.pack('<IIH', 2, len(definitions), 4)
    struct.pack_into('<I', strings, 0, len(strings))
    header = struct.pack('<HHIIIHH', 0x8664, 1, 0, 60+len(code)+len(relocation), len(symbols)//18, 0, 0)
    section = struct.pack('<8sIIIIIIHHI', b'.text', 0, 0, len(code), 60, 60+len(code) if relocation else 0, 0, bool(relocation), 0, 0x60500020)
    path.write_bytes(header+section+code+relocation+symbols+strings)


def exports(path):
    pe = Pe(path)
    rva, size = pe.directory(0)
    row = struct.unpack_from('<IIHHIIIIIII', pe.memory, rva)
    count, eat, names, ordinals = row[7], row[8], row[9], row[10]
    result = {}
    for i in range(count):
        name_rva = pe.integer(names+4*i, 4)
        name = bytes(pe.memory[name_rva:]).split(b'\0')[0].decode()
        ordinal = pe.integer(ordinals+2*i, 2)
        target = pe.integer(eat+4*ordinal, 4)
        result[name] = bytes(pe.memory[target:target+3]).hex()
    return result


def decode_imports(path):
    pe=Pe(path)
    rva,size=pe.directory(1)
    result=[]
    for at in range(rva,rva+size,20):
        row=struct.unpack_from('<5I',pe.memory,at)
        if not any(row):
            return result
        lookup,_,_,name,_=row
        dll=bytes(pe.memory[name:]).split(b'\0')[0].decode()
        for i in range(len(pe.memory)//pe.width):
            value=pe.integer(lookup+i*pe.width)
            if not value:
                break
            symbol=value&0xffff if value>>(pe.bits-1) else bytes(pe.memory[value+2:]).split(b'\0')[0].decode()
            result.append((dll,symbol))
        else:
            raise AssertionError('unterminated import lookup table')
    raise AssertionError('unterminated import descriptors')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--reference-only', action='store_true')
    parser.add_argument('--work-dir', type=Path)
    args = parser.parse_args()
    temporary = tempfile.TemporaryDirectory(prefix='bald-def-identities-')
    work = args.work_dir or Path(temporary.name)
    work.mkdir(parents=True, exist_ok=True)
    bald = [str(args.bald.resolve()), '-flavor', 'link']
    reference = [reference_lld('lld-link')]
    rows = []
    def run(command, cache=False):
        result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                                env=dict(os.environ, BALD_CACHE=str(work/'cache') if cache else '0'), timeout=90)
        assert result.returncode == 0, (command, result.stderr)
        return result
    # Each tuple includes the public name, local definition and exact DEF spelling.
    cases = [
        ('plain', 'foo', 'foo', 'foo=foo'),
        ('comma', 'a,b', 'foo', '"a,b"=foo'),
        ('equal', 'a=b', 'foo', '"a=b"=foo'),
        ('both-delimiters', 'a,b=c', 'c,d=e', '"a,b=c"="c,d=e"'),
        ('target-comma', 'pub', 'c,d', 'pub="c,d"'),
        ('target-equal', 'pub', 'c=d', 'pub="c=d"'),
        ('unalias-comma', 'a,b', 'a,b', '"a,b"'),
        ('unalias-equal', 'a=b', 'a=b', '"a=b"'),
        ('semicolon', 'a;b', 'foo', '"a;b"=foo'),
        ('space', 'a b', 'foo', '"a b"=foo'),
        ('quoted-nbsp', '\u00a0pub', 'foo', '"\u00a0pub"=foo'),
        ('quoted-target-nbsp', 'pub', 'foo\u00a0', 'pub="foo\u00a0"'),
        ('leading-nbsp', '\u00a0pub', 'foo', '\u00a0pub=foo'),
        ('leading-em', '\u2003pub', 'foo', '\u2003pub=foo'),
        ('trailing-nbsp', 'pub\u00a0', 'foo', 'pub\u00a0=foo'),
        ('target-nbsp', 'pub', 'foo\u00a0', 'pub=foo\u00a0'),
        ('quoted-vt', 'a\vb', 'foo', '"a\vb"=foo'),
        ('quoted-ff', 'a\fb', 'foo', '"a\fb"=foo'),
        ('interior-ff', 'a\fb', 'foo', 'a\fb=foo'),
        ('multiline-lf', 'a\nb', 'foo', '"a\nb"=foo'),
        ('multiline-crlf', 'a\r\nb', 'foo', '"a\r\nb"=foo'),
        ('quoted-cr', 'a\rb', 'foo', '"a\rb"=foo'),
    ]
    declarations = [
        ('single', 'LIBRARY first', 'first.dll'),
        ('same', 'LIBRARY first\nLIBRARY first', 'first.dll'),
        ('library-replaced', 'LIBRARY first\nLIBRARY second', 'second.dll'),
        ('name-replaced', 'NAME first\nNAME second', 'second.dll'),
        ('library-to-name', 'LIBRARY first\nNAME second', 'second.dll'),
        ('name-to-library', 'NAME first\nLIBRARY second', 'second.dll'),
        ('unnamed-library', 'LIBRARY first\nLIBRARY', 'x.dll'),
        ('unnamed-name', 'LIBRARY first\nNAME', 'x.dll'),
    ]
    all_cases = [(label, name, target, 'LIBRARY x\nEXPORTS\n'+entry+'\n', 'x.dll') for label, name, target, entry in cases]
    all_cases += [(label, 'foo', 'foo', decl+'\nEXPORTS\nfoo\n', dll) for label, decl, dll in declarations]
    for label, name, target, text, dll in all_cases:
        case = work/label
        case.mkdir(exist_ok=True)
        definition = case/'x.def'
        definition.write_bytes(text.encode())
        provider, consumer = case/'provider.obj', case/'consumer.obj'
        coff(provider, [target])
        coff(consumer, ['entry'], '__imp_'+name)
        archive = case/'provider.lib'
        run(['llvm-ar', 'rcs', archive, provider])
        expected = None
        for mode, driver in [('reference', reference), *([] if args.reference_only else [('candidate', bald)])]:
            destination = case/mode
            destination.mkdir(exist_ok=True)
            image, library, executable = destination/'x.dll', destination/'x.lib', destination/'consumer.exe'
            flags = ['/dll', '/noentry', '/nodefaultlib', '/def:'+str(definition), '/out:'+str(image), '/implib:'+str(library)]
            # Pull the aliased target through an archive, rather than eagerly
            # supplying it: this covers the independent export-root reader.
            run([*driver, archive, *flags])
            actual = exports(image)
            assert actual == {name:'31c0c3'}, (label, mode, actual)
            run([*driver, '/entry:entry', '/subsystem:console', '/nodefaultlib', consumer, library, '/out:'+str(executable)])
            imports = decode_imports(executable)
            assert imports == [(dll,name)], (label,mode,imports)
            if mode == 'reference':
                expected = (actual, imports)
            else:
                assert (actual,imports) == expected
                # Create, repeat and edit policy under incremental/cache state;
                # compare the edited image and import identity with a fresh link.
                run([*driver, archive, *flags, '/incremental'], cache=True)
                run([*driver, archive, *flags, '/incremental'], cache=True)
                edited_name='edited-'+name
                definition.write_bytes(('LIBRARY edited\nEXPORTS\n"'+edited_name+'"="'+target+'"\n').encode())
                coff(consumer,['entry'],'__imp_'+edited_name)
                run([*driver, archive, *flags, '/incremental'], cache=True)
                warm = exports(image)
                assert warm == {edited_name:'31c0c3'}
                run([*driver, '/entry:entry', '/subsystem:console', '/nodefaultlib', consumer, library, '/out:'+str(executable)])
                warm_imports = decode_imports(executable)
                assert warm_imports == [('edited.dll',edited_name)]
                run([*driver, archive, *flags])
                assert exports(image) == warm, (label, 'warm/fresh exports')
                run([*driver, '/entry:entry', '/subsystem:console', '/nodefaultlib', consumer, library, '/out:'+str(executable)])
                assert decode_imports(executable) == warm_imports
        rows.append(dict(label=label,definition=text,exports=expected[0],imports=expected[1],retained_fresh=not args.reference_only))
    # Unquoted VT must split exports while FF remains in identity content.
    for label, separator in [('space',' '),('tab','\t'),('vt','\v')]:
        case=work/('split-'+label); case.mkdir(exist_ok=True)
        coff(case/'p.obj',['a','foo'])
        (case/'x.def').write_bytes(('EXPORTS\na'+separator+'b=foo\n').encode())
        for mode,driver in [('reference',reference),*([] if args.reference_only else [('candidate',bald)])]:
            image=case/(mode+'.dll')
            run([*driver,'/dll','/noentry','/nodefaultlib',case/'p.obj','/def:'+str(case/'x.def'),'/out:'+str(image)])
            assert exports(image)=={'a':'31c0c3','b':'31c0c3'}
        rows.append(dict(label='split-'+label,exports=['a','b']))
    # GNU policy is established against GNU ld, independently of lld-link.
    gnu_rows = []
    for label, name, target, text, dll in all_cases:
        if label == 'interior-ff' or label in ('leading-nbsp','leading-em','trailing-nbsp','target-nbsp'):
            continue  # GNU splits FF and normalizes unquoted Unicode independently.
        case=work/('gnu-'+label); case.mkdir(exist_ok=True)
        definition=case/'x.def'; definition.write_bytes(text.encode())
        provider,consumer=case/'provider.obj',case/'consumer.obj'
        coff(provider,[target]); coff(consumer,['entry'],'__imp_'+name)
        expected_dll = dll
        if label in ('name-replaced','library-to-name'):
            expected_dll = 'second.exe'
        rejected=label.startswith('unnamed-')
        for mode,driver in [('reference',['ld','-m','i386pep']),*([] if args.reference_only else [('candidate',[str(args.bald.resolve()),'--no-fork','-m','i386pep'])])]:
            destination=case/mode; destination.mkdir(exist_ok=True)
            image,library,executable=destination/'x.dll',destination/'x.lib',destination/'consumer.exe'
            command=[*driver,'--shared',provider,definition,'--out-implib',library,'-o',image]
            if rejected:
                result=subprocess.run(list(map(str,command)),capture_output=True,text=True,timeout=90)
                assert result.returncode != 0,(label,mode,'GNU accepted missing operand')
                continue
            run(command)
            assert exports(image)=={name:'31c0c3'},(label,mode,exports(image))
            run([*driver,'--entry','entry',consumer,library,'-o',executable])
            assert decode_imports(executable)==[(expected_dll,name)],(label,mode,decode_imports(executable))
            if mode=='candidate':
                run([*command,'--incremental'],cache=True)
                run([*command,'--incremental'],cache=True)
                edited_name='edited-'+name
                definition.write_bytes(('LIBRARY edited\nEXPORTS\n"'+edited_name+'"="'+target+'"\n').encode())
                coff(consumer,['entry'],'__imp_'+edited_name)
                run([*command,'--incremental'],cache=True)
                warm=exports(image)
                assert warm=={edited_name:'31c0c3'}
                run([*driver,'--entry','entry',consumer,library,'-o',executable])
                warm_imports=decode_imports(executable)
                assert warm_imports==[('edited.dll',edited_name)]
                run(command)
                assert exports(image)==warm,(label,'GNU retained/fresh')
                run([*driver,'--entry','entry',consumer,library,'-o',executable])
                assert decode_imports(executable)==warm_imports
        gnu_rows.append(dict(label=label,rejected=rejected,import_identity=None if rejected else [expected_dll,name]))
    for label,separator in [('vt','\v'),('ff','\f')]:
        case=work/('gnu-split-'+label);case.mkdir(exist_ok=True)
        coff(case/'p.obj',['a','foo'])
        definition=case/'x.def'
        for mode,driver in [('reference',['ld','-m','i386pep']),*([] if args.reference_only else [('candidate',[str(args.bald.resolve()),'--no-fork','-m','i386pep'])])]:
            image,library=case/(mode+'.dll'),case/(mode+'.lib')
            command=[*driver,'--shared',case/'p.obj',definition,'--out-implib',library,'-o',image]
            for edited in [separator,' ','\t',separator]:
                definition.write_bytes(('LIBRARY x\nEXPORTS\na'+edited+'b=foo\n').encode())
                for flags in ([[],['--incremental'],['--incremental']] if mode=='candidate' else [[]]):
                    run([*command,*flags],cache=bool(flags))
                    assert exports(image)=={'a':'31c0c3','b':'31c0c3'},(label,mode,exports(image))
                    for public in ['a','b']:
                        coff(case/'consumer.obj',['entry'],'__imp_'+public)
                        executable=case/'consumer.exe'
                        run([*driver,'--entry','entry',case/'consumer.obj',library,'-o',executable])
                        assert decode_imports(executable)==[('x.dll',public)],(label,mode,public)
        gnu_rows.append(dict(label='split-'+label,exports=['a','b'],retained_whitespace_edits=not args.reference_only))
    # Export aliases also root definitions that only exist in LLVM IR.
    source=work/'lto.c';source.write_text('int foo(void) { return 0; }\n')
    bitcode=work/'lto.obj'
    run(['clang','--target=x86_64-pc-windows-msvc','-O2','-emit-llvm','-c',source,'-o',bitcode])
    lto_rows=[]
    for name in ['a,b','a=b']:
        definition=work/'lto.def';definition.write_text('EXPORTS\n"'+name+'"=foo\n')
        for mode,driver in [('reference',reference),*([] if args.reference_only else [('candidate',bald)])]:
            image=work/('lto-'+name.replace(',','comma').replace('=','equal')+'-'+mode+'.dll')
            run([*driver,'/dll','/noentry','/nodefaultlib',bitcode,'/def:'+str(definition),'/out:'+str(image)])
            assert exports(image)=={name:'31c0c3'},(mode,'LTO',exports(image))
        lto_rows.append(dict(public=name,exports={name:'31c0c3'}))
    if not args.reference_only:
        # Response files can carry NUL although argv itself cannot. Invalid
        # command-line strings must not enter structured DEF requests.
        for label,command,value in [
            ('slash',bald,'/export:'),
            ('gnu-joined',[str(args.bald.resolve()),'--no-fork','-m','i386pep'],'--export='),
            ('gnu-split',[str(args.bald.resolve()),'--no-fork','-m','i386pep'],'--export '),
        ]:
            response=work/(label+'.rsp')
            response.write_bytes((value+'\0a,b\0foo\0x=x\0\0\0').encode())
            result=subprocess.run([*command,'@'+str(response)],capture_output=True,text=True,timeout=90)
            assert result.returncode!=0 and 'export specification' in result.stderr.lower(),(label,'response-file DEF framing not rejected at ingestion',result.stderr)
    result=dict(reference_only=args.reference_only,reference=run([reference[0],'--version']).stdout.strip(),gnu_reference=run(['ld','--version']).stdout.splitlines()[0],cases=rows,gnu_cases=gnu_rows,lto_cases=lto_rows)
    if args.output:
        args.output.write_text(json.dumps(result,indent=2)+'\n')
    print(f'{len(rows)} MSVC and {len(gnu_rows)} GNU DEF cases passed; '+('references only' if args.reference_only else 'candidate/reference full DLL/import-library and retained/fresh checks'))

if __name__=='__main__':
    main()
