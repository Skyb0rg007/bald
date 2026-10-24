#!/usr/bin/env python3
"""F260: independent name lookup and PSI address traversal of real edited PDBs."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from script_support import load_script
f = load_script('test-correctness-new-findings.py', 'pdb_lookup_fixtures')

def word(data, at):
    return struct.unpack_from('<I', data, at)[0]

def bucket(name):
    value = 0
    while len(name) >= 4:
        value ^= int.from_bytes(name[:4],'little'); name=name[4:]
    if len(name)>=2:
        value ^= int.from_bytes(name[:2],'little'); name=name[2:]
    if name: value ^= name[0]
    value |= 0x20202020
    value ^= value >> 11
    return (value ^ (value >> 16)) % 4096

def offsets(index, key):
    size = word(index,8)
    bitmap = 16+size
    present = [i for i in range(4096) if word(index,bitmap+i//32*4) & (1 << (i%32))]
    if key not in present: return []
    i = present.index(key)
    start = word(index,bitmap+516+i*4)//12
    end = word(index,bitmap+516+(i+1)*4)//12 if i+1<len(present) else size//8
    return [word(index,16+j*8)-1 for j in range(start,end)]

def check(path, public_names, global_names):
    streams = f.streams(path)
    dbi = streams[3]
    gsi, psi_id, records_id = [struct.unpack_from('<H',dbi,at)[0] for at in [12,16,20]]
    records = streams[records_id]
    psi = streams[psi_id]
    index_size, map_size = struct.unpack_from('<II',psi)
    def find(index,name,kind,name_at):
        matches=[]
        for at in offsets(index,bucket(name)):
            length, actual_kind = struct.unpack_from('<HH',records,at)
            record = records[at:at+length+2]
            if actual_kind == kind and record[name_at:].split(b'\0',1)[0] == name[:0xff00-15]:
                matches.append(at)
        assert matches, (path,name,kind)
        return matches
    public_offsets = set()
    for name in public_names:
        public_offsets.update(find(psi[28:28+index_size],name.encode(),0x110e,14))
    for name in global_names:
        find(streams[gsi],name.encode(),0x1107,10)
    address_offsets = struct.unpack_from(f'<{map_size//4}I',psi,28+index_size)
    assert public_offsets <= set(address_offsets)
    coordinates=[]
    for at in address_offsets:
        assert struct.unpack_from('<H',records,at+2)[0] == 0x110e
        offset, section = struct.unpack_from('<IH',records,at+8)
        coordinates.append((section,offset))
    assert coordinates == sorted(coordinates)

with tempfile.TemporaryDirectory(prefix='bald-pdb-lookup-') as temporary:
    root=Path(temporary)
    for step in range(5):
        names = ['entry','Case','case','λ', 'solo' if step%2==0 else 'renamed']
        if step in [0, 4]: names.extend('long_'+'x'*(length-5) for length in [0xff00-16,0xff00-15,0xff00-14])
        if step == 2: names.remove('case')
        globals_ = ['constant','other' if step%2==0 else 'changed']
        source='.text\n'+''.join(f'.globl "{name}"\n"{name}":\n' for name in names)+'ret\n'
        source += '.section .debug$S,"dr"\n.long 4\n.long 0xf1,finish-symbols\nsymbols:\n'
        for i,name in enumerate(globals_):
            source += f'constant{i}:\n.short end{i}-constant{i}-2'
            source += f'\n.short 0x1107\n.long 0x74\n.short {step+42}\n.asciz "{name}"\n.p2align 2\nend{i}:\n'
        source+='finish:\n'
        (root/'edit.s').write_text(source)
        subprocess.run(['clang','-target','x86_64-windows-msvc','-c',root/'edit.s','-o',root/'edit.obj'],check=True)
        for binary, cache in [(f.LLD,'0'),(f.BINARY,str(root/'cache')),(f.BINARY,'0')]:
            pdb=root/'image.pdb'
            result=subprocess.run([binary,'/entry:entry','/subsystem:console','/nodefaultlib','/debug:full','/opt:noref,noicf','/incremental',
                '/pdb:'+str(pdb),'/out:'+str(root/'image.exe'),str(root/'edit.obj')],env=dict(os.environ,BALD_CACHE=cache),capture_output=True,timeout=60)
            assert result.returncode==0,result.stderr
            check(pdb,names,globals_)
    print('15 full/edited/reference PDB name lookups and complete public address maps passed')
