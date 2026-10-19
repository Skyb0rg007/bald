#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Bounded malformed Wasm/archive corpus; failures must preserve existing output.

Linux host runner. Structured invalid cases have explicit rejection oracles;
seeded mutations may remain valid and are checked for crashes/hangs and atomic
failure only. LLD outcomes are recorded independently, not used as the oracle.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import subprocess

MAGIC = b'\0asm\x01\0\0\0'


def u(n):
    result = bytearray()
    while n >= 128:
        result.append((n & 127) | 128); n >>= 7
    return bytes(result)+bytes([n])


def blob(data): return u(len(data))+data

def section(kind, data): return bytes([kind])+blob(data)

def custom(name, data): return section(0, blob(name.encode())+data)

def linking(symbols, extra=b''): return custom('linking', b'\x02'+section(8, symbols)+extra)

def header(name, size, trailer=b'`\n'):
    return name.ljust(16)+b'0'.ljust(12)+b'0'.ljust(6)+b'0'.ljust(6)+b'644'.ljust(8)+str(size).encode().ljust(10)+trailer


def archive(data):
    return b'!<arch>\n'+header(b'fixture.o/', len(data))+data+(b'\n' if len(data)%2 else b'')


def corpus(wide):
    ty = section(1,b'\x01\x60\x00\x01\x7f')
    fn = section(3,b'\x01\x00')
    mem = section(5,bytes([1,4 if wide else 0,1]))
    code = section(10,b'\x01'+blob(b'\x00\x41\x2a\x0b'))
    data = section(11,b'\x01\x00'+bytes([0x42 if wide else 0x41])+b'\x00\x0b'+blob(bytes(8)))
    prefix = MAGIC+ty+fn+mem+code+data
    function = b'\x00\x00\x00'+blob(b'result')
    datum = b'\x01\x00'+blob(b'value')+b'\x00\x00\x08'
    symbols = b'\x02'+function+datum
    metadata = linking(symbols)
    kind = 16 if wide else 5
    record = bytes([kind])+u(6)+u(1)+u(0)
    reloc = custom('reloc.DATA',u(4)+u(1)+record)
    valid = prefix+metadata+reloc
    cases = [('valid-object', valid, False), ('valid-archive', archive(valid), False),
             ('valid-empty-archive', b'!<arch>\n', False), ('valid-empty-thin', b'!<thin>\n', False)]
    odd = valid if len(valid)%2 else valid+custom('x',b'')
    if len(odd)%2 == 0: odd += custom('xy',b'')
    assert len(odd)%2
    cases.append(('valid-omitted-final-padding', archive(odd)[:-1], False))
    bad = {
        'truncated-section-header': MAGIC+b'\x01',
        'oversized-section': MAGIC+b'\x01'+u(0xffffffff)+b'\x00',
        'overflow-section-length': MAGIC+b'\x01\xff\xff\xff\xff\x1f',
        'unterminated-section-length': MAGIC+b'\x01'+b'\x80'*6,
        'unknown-section': prefix+section(14,b'')+metadata,
        'duplicate-type': prefix+ty+metadata,
        'missing-linking': prefix,
        'duplicate-linking': prefix+metadata+metadata,
        'linking-version': prefix+custom('linking',b'\x01'),
        'truncated-linking': prefix+custom('linking',b'\x02\x08\xff'),
        'huge-symbol-count': prefix+linking(u(0xffffffff)),
        'invalid-defined-function': prefix+linking(b'\x01\x00\x00'+u(0xffffffff)+blob(b'result')),
        'invalid-imported-function': prefix+linking(b'\x01\x00\x10'+u(0xffffffff)),
        'invalid-data-segment': prefix+linking(b'\x01\x01\x00'+blob(b'value')+u(0xffffffff)+b'\x00\x08'),
        'data-symbol-out-of-bounds': prefix+linking(b'\x01\x01\x00'+blob(b'value')+b'\x00'+u(0xffffffff)+b'\x08'),
        'invalid-symbol-kind': prefix+linking(b'\x01\xff\x00'),
        'invalid-symbol-utf8': prefix+linking(b'\x01\x00\x00\x00'+blob(b'\xff')),
        'invalid-constructor': prefix+linking(symbols,section(6,b'\x01\x00'+u(0xffffffff))),
        'invalid-alignment': prefix+linking(symbols,section(5,b'\x01'+blob(b'value')+u(64)+b'\x00')),
        'invalid-relocation-section': prefix+metadata+custom('reloc.DATA',u(0xffffffff)+u(1)+record),
        'invalid-relocation-symbol': prefix+metadata+custom('reloc.DATA',u(4)+u(1)+bytes([kind])+u(6)+u(0xffffffff)+u(0)),
        'invalid-relocation-offset': prefix+metadata+custom('reloc.DATA',u(4)+u(1)+bytes([kind])+u(0xffffffff)+u(1)+u(0)),
        'invalid-relocation-kind': prefix+metadata+custom('reloc.DATA',u(4)+u(1)+bytes([28])+u(6)+u(1)+u(0)),
        'invalid-relocation-type': prefix+metadata+custom('reloc.DATA',u(4)+u(1)+bytes([6])+u(6)+u(0xffffffff)),
        'unpadded-relocation': prefix+metadata+custom('reloc.DATA',u(4)+u(1)+bytes([3])+u(6)+u(1)+u(0)),
        'overlapping-relocations': prefix+metadata+custom('reloc.DATA',u(4)+u(2)+record+record),
        'truncated-relocation-addend': prefix+metadata+custom('reloc.DATA',u(4)+u(1)+record[:-1]+b'\x80'),
        'archive-bad-trailer': b'!<arch>\n'+header(b'a.o/',0,b'xx'),
        'archive-bad-size': b'!<arch>\n'+header(b'a.o/',0)[:48]+b'not-a-size'+b'`\n',
        'archive-body-overflow': b'!<arch>\n'+header(b'a.o/',9999999999),
        'archive-bad-name-offset': b'!<arch>\n'+header(b'/9999',0),
        'thin-missing-member': b'!<thin>\n'+header(b'missing.o/',20),
        'archive-malformed-member': archive(MAGIC+b'\x01'),
    }
    if wide:
        absolute = b'\x01'+u(0x200)+blob(b'value')+u(0)+u(1<<32)+u(0)
        bad['relocation-value-overflow'] = prefix+linking(b'\x02'+function+absolute)+custom('reloc.DATA',u(4)+u(1)+bytes([5])+u(6)+u(1)+u(0))
    for length in range(1,60):
        for magic,label in [(b'!<arch>\n','archive'),(b'!<thin>\n','thin')]:
            bad[f'{label}-header-{length}'] = magic+header(b'a.o/',0)[:length]
    bad['archive-trailing-header'] = archive(valid)+header(b'next.o/',0)[:17]
    cases += [(name,data,'final' if name == 'relocation-value-overflow' else True) for name,data in bad.items()]
    # Mutations are deliberately not assumed invalid: e.g. a changed custom
    # section name or integer constant can still be a valid object.
    rng = random.Random(0xBA1D + wide)
    for i in range(256):
        mutated = bytearray(valid)
        for _ in range(rng.randrange(1,5)):
            offset = rng.randrange(len(mutated)); mutated[offset] ^= rng.randrange(1,256)
        cases.append((f'mutation-{i}',bytes(mutated),None))
    for cut in range(len(valid)):
        cases.append((f'truncation-{cut}',valid[:cut],None))
    return cases


def limits():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(5,5))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--linker', action='append', type=Path, required=True)
    p.add_argument('--reference', type=Path, required=True)
    p.add_argument('--directory', type=Path, required=True)
    a = p.parse_args();d=a.directory.resolve();d.mkdir(parents=True,exist_ok=True)
    tools=[('reference',a.reference.absolute()), *[(f'{i}-{x.name}',x.absolute()) for i,x in enumerate(a.linker)]]
    report={'status':'running','limits':{'wall_seconds':10,'cpu_seconds':5,'address_space_bytes':2*1024**3},'tools':{n:{'path':str(x),'sha256':hashlib.sha256(x.read_bytes()).hexdigest()} for n,x in tools},'runs':[],'failures':[],'reference_observations':[]}
    env={**os.environ,'RAYON_NUM_THREADS':'2','LLVM_DISABLE_SYMBOLIZATION':'1'}
    marker=b'existing output must survive a failed link\n'
    def save(): (d/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    save()
    def check(work, wide, name, data, label, linker, partial, reject):
        source=work/(name+('.a' if data.startswith(b'!<') else '.o'));source.write_bytes(data)
        out=work/(label+'.output');out.write_bytes(marker)
        cmd=[str(linker),'-m','wasm64' if wide else 'wasm32','--no-entry','--no-gc-sections','--threads=2',*(['-r'] if partial else []),str(source),'-o',str(out)]
        row={'width':64 if wide else 32,'case':name,'tool':label,'partial':partial,'must_reject':reject,'input_sha256':hashlib.sha256(data).hexdigest()}
        try:
            r=subprocess.run(cmd,env=env,capture_output=True,timeout=10,preexec_fn=limits)
            stderr=r.stderr.decode('utf-8','replace');row.update(exit=r.returncode,diagnostic=stderr[:2000],preserved=out.exists() and out.read_bytes()==marker)
            reason=None
            if r.returncode<0 or any(x in stderr.lower() for x in ('panicked at','stack dump','stack overflow','memory allocation of')):reason='crash'
            elif r.returncode and not row['preserved']:reason='failed link changed output'
            elif r.returncode and not stderr.strip():reason='missing diagnostic'
            elif label != 'reference' and name in ('invalid-defined-function', 'invalid-relocation-symbol') and str(source) not in stderr:reason='diagnostic omits input name'
            elif reject is True and not r.returncode:reason='accepted invalid input for this output mode'
            elif reject is False and r.returncode:reason='rejected valid control'
            elif not r.returncode and (not out.exists() or not out.read_bytes().startswith(MAGIC)):reason='missing Wasm output'
        except subprocess.TimeoutExpired:
            row['timeout']=True;reason='timeout'
        report['runs'].append(row)
        if reason:
            finding={**row,'reason':reason,'command':cmd}
            if label == 'reference': report['reference_observations'].append(finding)
            else:
                report['failures'].append(finding)
                print('FAIL',label,name,'partial' if partial else 'final',reason,flush=True)
        return out.read_bytes() if row.get('exit') == 0 and out.exists() else None

    for wide in (False,True):
        work=d/('64' if wide else '32');work.mkdir(exist_ok=True)
        for name,data,reject in corpus(wide):
            for label,linker in tools:
                # Mutations can remain valid; structured cases exercise both paths.
                modes=(False,True) if reject is not None else (len(data)%2==0,)
                for partial in modes:
                    expected = (not partial) if reject == 'final' else reject
                    output = check(work,wide,name,data,label,linker,partial,expected)
                    if reject == 'final' and partial and output is not None:
                        # A relocatable object can defer value overflow. The final
                        # link must still reject it without changing old output.
                        check(work,wide,name+'-after-'+label+'-partial',output,label,linker,False,True)
            save()
        print('Finished width',64 if wide else 32,flush=True)
    report['status']='failed' if report['failures'] else 'passed';save()
    print(f"{len(report['runs'])} cases; {len(report['failures'])} failures")
    raise SystemExit(bool(report['failures']))


if __name__=='__main__':main()
