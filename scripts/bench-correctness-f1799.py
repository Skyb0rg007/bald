#!/usr/bin/env python3
"""Paired mixed link-order qualification: BASELINE CANDIDATE OUTPUT (Linux x86-64)."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess as sp
import sys
import time

root = Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
env = dict(os.environ, BALD_CACHE='off')
binaries = dict(zip(['baseline','candidate'], [Path(p).resolve() for p in sys.argv[1:3]]))
objects = []
for i in range(32):
    parts = []
    for j in range(128):
        for tag, (kind, flags, typ) in enumerate([('data','aw','progbits'),('rodata','a','progbits'),('bss','aw','nobits')], 1):
            name = f'.{kind}.v{i}_{j}'
            parts.append(f'.section {name},"{flags}",@{typ}\n.p2align 3\n.zero 8\n.section asan_globals,"ao",@progbits,{name}\n.p2align 3\n.quad {(i*128+j)*3+tag}\n')
    source = root/f'{i}.s'
    source.write_text(''.join(parts)+'.section .note.GNU-stack,"",@progbits\n')
    obj = source.with_suffix('.o')
    sp.run(['as', source, '-o', obj], check=True)
    objects.append(obj)
source = root/'main.s'
source.write_text('.text\n.globl _start\n_start: ret\n.section .note.GNU-stack,"",@progbits\n')
obj = source.with_suffix('.o')
sp.run(['as', source, '-o', obj], check=True)
objects.append(obj)
commands = {}
for name, binary in binaries.items():
    directory = root/name
    directory.mkdir(exist_ok=True)
    tool = directory/'ld.lld'
    tool.unlink(missing_ok=True)
    tool.symlink_to(binary)
    commands[name] = list(map(str, [tool, '--no-fork', '--threads=1', *objects, '-o', root/'out']))
samples = {name:[] for name in commands}
for round_index in range(35):
    order = ['baseline','candidate'] if round_index%2 == 0 else ['candidate','baseline']
    for name in order:
        start = time.perf_counter()
        sp.run(commands[name], env=env, capture_output=True, check=True)
        elapsed = 1000*(time.perf_counter()-start)
        if round_index >= 4:
            samples[name].append(elapsed)

def inspect(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff+i*entsize) for i in range(count)]
    string_header = headers[strings]
    names = data[string_header[4]:string_header[4]+string_header[5]]
    text = [names[h[0]:].split(b'\0')[0].decode() for h in headers]
    indices = {name:i for i,name in enumerate(text)}
    header = headers[indices['asan_globals']]
    payload = data[header[4]:header[4]+header[5]]
    parent_tags = {'.data':1, '.rodata':2, '.bss':3}
    parents = sorted(parent_tags, key=indices.get)
    expected = b''.join(struct.pack('<Q', i*3+parent_tags[parent]) for parent in parents for i in range(32*128))
    linked = text[header[6]]
    return {'flags':header[2], 'linked_section':linked, 'payload_in_final_order':payload == expected, 'correct':payload == expected and bool(header[2]&128) and linked == parents[0], 'output_sha256':hashlib.sha256(data).hexdigest()}
outputs = {}
for name in commands:
    sp.run(commands[name], env=env, capture_output=True, check=True)
    outputs[name] = inspect((root/'out').read_bytes())
assert outputs['candidate']['correct'], outputs
medians = {name:statistics.median(values) for name,values in samples.items()}
result = {'median_ms':medians, 'candidate_over_baseline':medians['candidate']/medians['baseline'], 'samples_ms':samples, 'outputs':outputs, 'parameters':{'objects':32,'globals_per_storage_class_per_object':128,'metadata_records':12288,'measured_pairs':31,'warmup_pairs':4}, 'provenance':{name:hashlib.sha256(binary.read_bytes()).hexdigest() for name,binary in binaries.items()}}
(root/'results.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({key:value for key,value in result.items() if key!='samples_ms'},indent=2))
