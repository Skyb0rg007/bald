#!/usr/bin/env python3
"""Raw PE DEF identities, GNU lexical follow-through, sizes and /ORDER links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from correctness_pe_image import Pe
from reference_lld import reference_lld


def coff(path, definitions, imported=None, comdat=False, section=b'.text'):
    strings=bytearray(b'\0'*4);symbols=bytearray();headers=[];payload=bytearray()
    count=len(definitions) if comdat else 1
    cursor=20+40*count
    def symbol(name,value,number,kind=2,aux=0):
        offset=len(strings);strings.extend(name+b'\0')
        symbols.extend(struct.pack('<IIIhHBB',0,offset,value,number,0x20 if kind==2 else 0,kind,aux))
    if comdat:
        for index,(name,value) in enumerate(definitions.items(),1):
            code=b'\xb8'+struct.pack('<I',value)+b'\xc3'
            headers.append(struct.pack('<8sIIIIIIHHI',section,0,0,len(code),cursor,0,0,0,0,0x60501020))
            payload.extend(code);cursor+=len(code)
            symbol(section,0,index,3,1)
            symbols.extend(struct.pack('<IHHIhBBH',len(code),0,0,0,0,2,0,0))
            symbol(name,0,index)
    else:
        code=bytearray()
        for name,value in definitions.items():
            symbol(name,len(code),1)
            code.extend(b'\xb8'+struct.pack('<I',value)+b'\xc3' if imported is None else b'\xff\x15\0\0\0\0\xc3')
        reloc=b''
        if imported is not None:
            symbol(imported,0,0)
            reloc=struct.pack('<IIH',2,len(definitions),4)
        headers.append(struct.pack('<8sIIIIIIHHI',section,0,0,len(code),cursor,cursor+len(code) if reloc else 0,0,bool(reloc),0,0x60500020))
        payload.extend(code+reloc);cursor+=len(code)+len(reloc)
    struct.pack_into('<I',strings,0,len(strings))
    path.write_bytes(struct.pack('<HHIIIHH',0x8664,count,0,cursor,len(symbols)//18,0,0)+b''.join(headers)+payload+symbols+strings)


def cstring(data,at):
    return bytes(data[at:]).split(b'\0',1)[0]


def exports(path):
    pe=Pe(path);rva,_=pe.directory(0);row=struct.unpack_from('<IIHHIIIIIII',pe.memory,rva)
    result={}
    for index in range(row[7]):
        name=cstring(pe.memory,pe.integer(row[9]+index*4,4));ordinal=pe.integer(row[10]+index*2,2)
        target=pe.integer(row[8]+ordinal*4,4)
        result[name]=(target,bytes(pe.memory[target:target+6]))
    return result


def imports(path):
    pe=Pe(path);rva,size=pe.directory(1);result=[]
    for at in range(rva,rva+size,20):
        row=struct.unpack_from('<5I',pe.memory,at)
        if not any(row):return result
        lookup,_,_,module,_=row
        for index in range(len(pe.memory)//pe.width):
            value=pe.integer(lookup+index*pe.width)
            if not value:break
            name=value&65535 if value>>(pe.bits-1) else cstring(pe.memory,value+2)
            result.append((cstring(pe.memory,module),name))
        else:raise AssertionError('unterminated import lookup')
    raise AssertionError('unterminated import directory')


def sizes(path):
    pe=Pe(path)
    return struct.unpack_from('<QQQQ',pe.data,pe.nt+24+72)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald',type=Path,required=True)
    parser.add_argument('--work-dir',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--reference-only',action='store_true')
    args=parser.parse_args();temporary=tempfile.TemporaryDirectory(prefix='bald-round2-def-')
    work=args.work_dir or Path(temporary.name);work.mkdir(parents=True,exist_ok=True)
    bald=str(args.bald.resolve());rows=[]
    modes={'lld':[reference_lld('lld-link')],'gnu':['ld','-mi386pep']}
    def run(command,cache=False,ok=True):
        r=subprocess.run(list(map(str,command)),capture_output=True,timeout=90,env=dict(os.environ,BALD_CACHE=str(work/'cache') if cache else '0'))
        if ok:assert r.returncode==0,(command,r.stderr.decode(errors='backslashreplace'))
        return r
    def drivers(mode):
        return [('reference',modes[mode])]+([] if args.reference_only else [('candidate',[bald,'-flavor','link'] if mode=='lld' else [bald,'--no-fork','-mi386pep'])])
    def link(driver,mode,obj,definition,image,library,flags=(),retained=False):
        if mode=='lld':command=[*driver,'/dll','/noentry','/nodefaultlib',*obj,'/def:'+str(definition),'/out:'+str(image),'/implib:'+str(library),*flags]
        else:command=[*driver,'--shared',*obj,definition,'--out-implib',library,'-o',image,*flags]
        return run([*command,*(['/incremental' if mode=='lld' else '--incremental'] if retained else [])],cache=retained)
    def consumer(driver,mode,obj,library,image):
        return run([*driver,*(['/entry:entry','/subsystem:console','/nodefaultlib'] if mode=='lld' else ['--entry','entry']),obj,library,*(['/out:'+str(image)] if mode=='lld' else ['-o',image])])
    def check_identity(label,mode,text,expected,module=b'x.dll',definitions=None):
        case=work/(mode+'-'+label);case.mkdir(exist_ok=True)
        obj,definition=case/'p.obj',case/'x.def';coff(obj,definitions or {b'foo':17,b'a':19});definition.write_bytes(text)
        oracle=None
        for kind,driver in drivers(mode):
            dest=case/kind;dest.mkdir(exist_ok=True);image,library=dest/'x.dll',dest/'x.lib'
            link(driver,mode,[obj],definition,image,library)
            actual=exports(image);assert set(actual)==set(expected),(label,mode,kind,actual)
            codes={name:code for name,(_,code) in actual.items()}
            assert codes=={name:b'\xb8'+struct.pack('<I',value)+b'\xc3' for name,value in expected.items()},(label,mode,codes)
            bound=[]
            for index,name in enumerate(expected):
                client=dest/f'client{index}.obj';coff(client,{b'entry':0},b'__imp_'+name)
                executable=dest/f'client{index}.exe';consumer(driver,mode,client,library,executable)
                assert imports(executable)==[(module,name)],(label,kind,imports(executable))
                bound.append((module.hex(),name.hex()))
            if kind=='reference':oracle=(codes,bound)
            else:
                assert (codes,bound)==oracle
                link(driver,mode,[obj],definition,image,library,retained=True)
                # A retained export identity edit must replace the public bytes.
                edited={b'edited-'+name:value for name,value in expected.items()}
                source=b'LIBRARY edited\nEXPORTS\n'+b''.join(b'"'+name+b'"=foo\n' for name in edited)
                definition.write_bytes(source);link(driver,mode,[obj],definition,image,library,retained=True)
                warm={name:code for name,(_,code) in exports(image).items()}
                assert set(warm)==set(edited),(label,'retained names',warm)
                assert all(code==b'\xb8'+struct.pack('<I',17)+b'\xc3' for code in warm.values())
                for index,name in enumerate(edited):
                    client=dest/f'edited{index}.obj';coff(client,{b'entry':0},b'__imp_'+name)
                    executable=dest/f'edited{index}.exe';consumer(driver,mode,client,library,executable)
                    assert imports(executable)==[(b'edited.dll',name)]
                link(driver,mode,[obj],definition,image,library)
                assert {name:code for name,(_,code) in exports(image).items()}==warm
        rows.append(dict(group='identity',label=label,mode=mode,input_hex=text.hex(),exports={k.hex():v for k,v in expected.items()},module_hex=module.hex(),retained=not args.reference_only))
    controls=[('ascii',b'EXPORTS foo\n',{b'foo':17},b'x.dll',None),('utf8','EXPORTS "λ"=foo\n'.encode(),{'λ'.encode():17},b'x.dll',None),('quoted-ff',b'EXPORTS "a\xffb"=foo\n',{b'a\xffb':17},b'x.dll',None),('module-ff',b'LIBRARY "x\xff.dll"\nEXPORTS foo\n',{b'foo':17},b'x\xff.dll',None),('comment-ff',b'; comment \xff\nEXPORTS foo\n',{b'foo':17},b'x.dll',None),('marker-collision',b'EXPORTS "a\x80"=foo\n"a'+chr(0xe080).encode()+b'"=a\n',{b'a\x80':17,b'a'+chr(0xe080).encode():19},b'x.dll',None),('two-bytes',b'EXPORTS "a\xff"=foo\n"a\x80"=a\n',{b'a\xff':17,b'a\x80':19},b'x.dll',None),('raw-target',b'EXPORTS "p\xff"="t\x80"\n',{b'p\xff':23},b'x.dll',{b't\x80':23,b'foo':17})]
    for mode in modes:
        for values in controls:check_identity(values[0],mode,values[1],values[2],values[3],values[4])
        check_identity('unquoted-80',mode,b'EXPORTS a\x80b=foo\n', {b'a\x80b':17} if mode=='lld' else {b'a':19,b'b':17})
    # GNU quote kinds/newline boundaries and following statements, plus VT/FF.
    for quote in [b'"',b"'"]:
        for separator in [b'\n',b'\r\n',b'\r',b' ']:
            name=b'a'+separator+b'b';entry=quote+name+quote+b'=foo'
            check_identity('quote-'+quote.hex()+'-'+separator.hex(),'gnu',b'EXPORTS\n'+entry+b'\nLIBRARY x\n',{name:17})
    for separator in [b' ',b'\t',b'\v',b'\f']:
        check_identity('separator-'+separator.hex(),'gnu',b'EXPORTS\na'+separator+b'b=foo\n',{b'a':19,b'b':17})
    for quote in [b'\v',b'\f']:
        check_identity('quoted-control-'+quote.hex(),'gnu',b'EXPORTS\n"a'+quote+b'b"=foo\n',{b'a'+quote+b'b':17})
    # Repeated compound DEF fields have different GNU and LLVM inheritance.
    for mode in modes:
        for index,keyword in enumerate(['STACKSIZE','HEAPSIZE']):
            for label,values in [('full-short',['131072,32768','262144']),('three',['131072,32768','262144','524288']),('short-full',['131072','262144,16384']),('full-full',['131072,32768','262144,16384']),('short',['262144']),('zero',['131072,32768','262144,0']),('zero-short',['131072,32768','262144,0','524288'])]:
                case=work/(mode+'-'+keyword+'-'+label);case.mkdir(exist_ok=True);coff(case/'p.obj',{b'foo':17});definition=case/'x.def'
                text=(''.join(keyword+' '+v+'\n' for v in values)+'EXPORTS foo\n').encode();definition.write_bytes(text)
                oracle=None;edited_oracle=None
                edited=text.replace(b'EXPORTS foo\n',(keyword+' 1048576\nEXPORTS foo\n').encode())
                for kind,driver in drivers(mode):
                    dest=case/kind;dest.mkdir(exist_ok=True);image,library=dest/'x.dll',dest/'x.lib'
                    link(driver,mode,[case/'p.obj'],definition,image,library);actual=sizes(image)
                    if kind=='reference':
                        oracle=actual;definition.write_bytes(edited)
                        link(driver,mode,[case/'p.obj'],definition,image,library);edited_oracle=sizes(image)
                        definition.write_bytes(text)
                    else:
                        assert actual==oracle,(mode,keyword,label,actual,oracle)
                        link(driver,mode,[case/'p.obj'],definition,image,library,retained=True)
                        assert sizes(image)==oracle
                        definition.write_bytes(edited);link(driver,mode,[case/'p.obj'],definition,image,library,retained=True)
                        assert sizes(image)==edited_oracle,(mode,keyword,label,'edited',sizes(image),edited_oracle)
                        link(driver,mode,[case/'p.obj'],definition,image,library);assert sizes(image)==edited_oracle
                rows.append(dict(group='sizes',mode=mode,label=keyword+'-'+label,values=values,headers=oracle))
    # Multiple /DEF flags use the last file; definitions override LLVM CLI sizes.
    case=work/'channels';case.mkdir(exist_ok=True);coff(case/'p.obj',{b'foo':17})
    (case/'a.def').write_text('STACKSIZE 131072,32768\nEXPORTS foo\n');(case/'b.def').write_text('STACKSIZE 262144\nHEAPSIZE 524288,8192\nEXPORTS foo\n')
    for flags in [[],['/stack:1048576,65536','/heap:1048576,32768'],['/def:'+str(case/'a.def')],['/stack:1048576,65536','/def:'+str(case/'a.def')]]:
        oracle=None
        for kind,driver in drivers('lld'):
            image,library=case/(kind+'.dll'),case/(kind+'.lib')
            # Earlier /DEF appears before final b.def and must be replaced.
            run([*driver,'/dll','/noentry','/nodefaultlib',case/'p.obj',*flags,'/def:'+str(case/'b.def'),'/out:'+str(image),'/implib:'+str(library)])
            if kind=='reference':oracle=sizes(image)
            else:assert sizes(image)==oracle,(flags,sizes(image),oracle)
        rows.append(dict(group='channels',flags=flags,headers=oracle))
    # GNU command-line reserve/commit values retain their precedence over DEF.
    for flags in [['--stack','1048576,65536','--heap','1048576,32768'],['--stack','1048576','--heap','1048576']]:
        oracle=None
        for kind,driver in drivers('gnu'):
            image,library=case/(kind+'-gnu.dll'),case/(kind+'-gnu.lib')
            run([*driver,'--shared',case/'p.obj',*flags,case/'b.def','--out-implib',library,'-o',image])
            if kind=='reference':oracle=sizes(image)
            else:assert sizes(image)==oracle,(flags,sizes(image),oracle)
        rows.append(dict(group='channels',mode='gnu',flags=flags,headers=oracle))
    # Actual COMDAT leaders, including exact byte and padded UTF-8 names.
    for exact in [False,True]:
        names={b'foo':11,b'bar':22}
        if exact:names.update({b'bar\xff':33,'bar\u00a0'.encode():44})
        case=work/('order-exact' if exact else 'order-missing');case.mkdir(exist_ok=True);coff(case/'p.obj',names,comdat=True)
        definition=case/'x.def';definition.write_bytes(b'EXPORTS\n'+b''.join(b'"'+name+b'"\n' for name in names))
        records=[padding+b'bar'+padding+b'\nfoo\n' for padding in [b'',b' ',b'\t',b'\v',b'\f',b'\r']]
        records += [character+b'bar\nfoo\n' for character in ['\u00a0'.encode(),'\u2003'.encode(),'\u0085'.encode(),'\u3000'.encode()]]
        records += [b'bar'+character+b'\nfoo\n' for character in ['\u00a0'.encode(),'\u2003'.encode(),'\u0085'.encode(),'\u3000'.encode(),b'\xff']]
        for number,record in enumerate(records):
            order=case/'x.order';order.write_bytes(record);oracle=None
            for kind,driver in drivers('lld'):
                dest=case/kind;dest.mkdir(exist_ok=True);image,library=dest/'x.dll',dest/'x.lib'
                result=link(driver,'lld',[case/'p.obj'],definition,image,library,['/opt:noref','/opt:noicf','/order:@'+str(order)])
                ranked=[name.hex() for name,_ in sorted(exports(image).items(),key=lambda item:item[1][0])]
                missing=b'LNK4037' in result.stderr
                if kind=='reference':oracle=(ranked,missing)
                else:
                    assert (ranked,missing)==oracle,(record,ranked,oracle,result.stderr)
                    link(driver,'lld',[case/'p.obj'],definition,image,library,['/opt:noref','/opt:noicf','/order:@'+str(order)],retained=True)
                    order.write_bytes(b'foo\nbar\n')
                    link(driver,'lld',[case/'p.obj'],definition,image,library,['/opt:noref','/opt:noicf','/order:@'+str(order)],retained=True)
                    warm=[name for name,_ in sorted(exports(image).items(),key=lambda item:item[1][0])]
                    link(driver,'lld',[case/'p.obj'],definition,image,library,['/opt:noref','/opt:noicf','/order:@'+str(order)])
                    assert [name for name,_ in sorted(exports(image).items(),key=lambda item:item[1][0])]==warm
            rows.append(dict(group='order',exact=exact,input_hex=record.hex(),ranked=oracle[0],missing=oracle[1],retained=not args.reference_only))
    if not args.reference_only:
        # Unsupported byte identities must fail before replacing prior products.
        case=work/'unsupported';case.mkdir(exist_ok=True)
        coff(case/'p.obj',{b'foo':17,b't\x80':23})
        (case/'ir.c').write_text('int ir_function(void) { return 1; }\n')
        run(['clang','--target=x86_64-pc-windows-msvc','-O2','-emit-llvm','-c',case/'ir.c','-o',case/'ir.obj'])
        for label,text,extra in [
            ('mixed-lto',b'EXPORTS "p\xff"="t\x80"\n',[case/'ir.obj']),
            ('raw-section',b'EXPORTS foo\nSECTIONS "a\xff" READ\n',[]),
        ]:
            definition=case/'x.def';definition.write_bytes(text)
            image,library=case/'x.dll',case/'x.lib';image.write_bytes(b'prior-image');library.write_bytes(b'prior-library')
            result=run([bald,'-flavor','link','/dll','/noentry','/nodefaultlib',case/'p.obj',*extra,'/def:'+str(definition),'/out:'+str(image),'/implib:'+str(library)],ok=False)
            assert result.returncode!=0,(label,'accepted unsupported raw route')
            assert b'unsupported' in result.stderr.lower() or b'not supported' in result.stderr.lower(),result.stderr
            assert image.read_bytes()==b'prior-image' and library.read_bytes()==b'prior-library'
            rows.append(dict(group='unsupported',label=label,no_publication=True,diagnostic=result.stderr.decode(errors='backslashreplace')))
    args.output.write_text(json.dumps(dict(reference_only=args.reference_only,candidate_sha256=None if args.reference_only else hashlib.sha256(args.bald.read_bytes()).hexdigest(),cases=rows),indent=2)+'\n')
    print(f'{len(rows)} raw identity/GNU lexical/header/channel/order cases passed'+(' (references only)' if args.reference_only else ' with full candidate/reference links'))

if __name__=='__main__':main()
