#!/usr/bin/env python3
"""F274: full-link profile grammar, identity, runtime and edited layout checks."""
import argparse
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess
import tempfile
import time

from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary', type=Path)
parser.add_argument('--baseline', type=Path)
args = parser.parse_args()
args.binary = args.binary.resolve()
env = dict(os.environ, BALD_CACHE='0')


def run(command, success=True):
    p = subprocess.run(list(map(str, command)), env=env, capture_output=True, timeout=90)
    if success:
        assert p.returncode == 0, (command, p.stderr)
    return p


def order(output):
    data = output.read_bytes()
    # Decode ELF64 little-endian symtab/strtab directly, preserving all symbol bytes.
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff+i*entsize) for i in range(count)]
    rows = []
    for header in headers:
        if header[1] != 2:
            continue
        strings = headers[header[6]]
        strings = data[strings[4]:strings[4]+strings[5]]
        for off in range(header[4], header[4]+header[5], header[9]):
            name, info, _, section, value, _ = struct.unpack_from('<IBBHQQ', data, off)
            if section and (info >> 4) and (info & 15) in [0, 2]:
                end = strings.find(b'\0', name)
                rows.append((value, strings[name:end]))
    return [name for _, name in sorted(rows)]


with tempfile.TemporaryDirectory(prefix='bald-call-graph-repair-') as temp:
    root = Path(temp)
    candidate = root / 'ld.lld'
    candidate.symlink_to(args.binary)
    source = root / 'input.s'
    source.write_text(''.join(f'.section .text.{name},"ax"\n.globl {name}\n'
                            f'{name}: mov ${value}, %eax\nret\n'
                            for name, value in [('a', 11), ('b', 22), ('c', 33)]))
    obj = root / 'input.o'
    run(['clang', '-c', source, '-o', obj])
    profile = root / 'profile'
    cases = [b'a b 010\na c 9\n']
    cases += [b'a b ' + count + b'\n' for count in [
        b'0', b'10', b'0x10', b'0X10', b'0b10', b'0B10', b'0o10',
        b'18446744073709551615', b'0xffffffffffffffff', b'08', b'+1', b'-1',
        b'18446744073709551616', b'0O10', b'0x', b'0b2', b'0o8', b'1 extra', b'1 #comment',
        '1\u00a0'.encode()]]
    cases += [b'a\tb\t1\n', b'a  b 1\n', b' \ta b 1\t \r\n', b'#comment\na b 1\n', b'']
    for index, text in enumerate(cases):
        profile.write_bytes(text)
        results = []
        for label, linker in [('bald', candidate), ('lld', reference_lld('ld.lld'))]:
            output = root / f'{index}-{label}.so'
            output.write_bytes(b'UNCHANGED')
            result = run([linker, '-shared', obj, '--call-graph-ordering-file='+str(profile),
                          '-o', output], success=False)
            results.append(result.returncode == 0)
            if result.returncode:
                assert output.read_bytes() == b'UNCHANGED'
            else:
                # Execute in an independent child so ctypes cannot reuse a prior image.
                run(['python3', '-c', 'import ctypes,sys; d=ctypes.CDLL(sys.argv[1]); '
                     'assert [d.a(),d.b(),d.c()]==[11,22,33]', output])
        assert results[0] == results[1], (text, results)
        if results[0]:
            assert order(root / f'{index}-bald.so') == order(root / f'{index}-lld.so'), text
    # Existing byte-distinct caller/callee names must select the same sections as LLVM.
    identities = [x.encode() for x in ['\u00a0', '\u2003', '\u3000', '\u0085']] + [b'\xff']
    identities += [b'\t', b'\x0b', b'\x0c']
    count = 0
    for space in identities:
        for padded in [space+b'a', b'a'+space, b'a'+space+b'x']:
            source.write_bytes(b''.join(b'.section .text.s'+str(i).encode()+b',"ax"\n.globl "'+name+
                b'"\n"'+name+b'": ret\n' for i, name in enumerate([b'a', b'b', b'c', padded])))
            run(['clang', '-c', source, '-o', obj])
            for caller in [True, False]:
                profile.write_bytes((padded+b' b' if caller else b'b '+padded)+b' 100\n')
                outputs = []
                for label, linker in [('bald', candidate), ('lld', reference_lld('ld.lld'))]:
                    output = root / f'identity-{label}.so'
                    run([linker, '-shared', obj, '--call-graph-ordering-file='+str(profile), '-o', output])
                    outputs.append(order(output))
                assert outputs[0] == outputs[1], (padded, caller, outputs)
                count += 1
    # Reuse the same output and cache while editing the file, then compare fresh bytes.
    output = root / 'warm.so'
    command = [candidate, '-shared', '--incremental', obj,
               '--call-graph-ordering-file='+str(profile), '-o', output]
    for text in [b'a b 8\na c 9\n', b'a b 010\na c 9\n', b'a b 12\na c 9\n',
                 padded+b' b 100\n', b'a b 100\n', b'b '+padded+b' 100\n']:
        profile.write_bytes(text)
        env['BALD_CACHE'] = str(root / 'cache')
        run(command)
        warm = output.read_bytes()
        env['BALD_CACHE'] = '0'
        run(command)
        assert output.read_bytes() == warm
    profile.write_bytes(b'a b 08\n')
    previous = output.read_bytes()
    assert run(command, success=False).returncode != 0
    assert output.read_bytes() == previous
    print(f'F274: {len(cases)} grammar/runtime pairs and {count} byte-identity layout pairs passed')
    # Measure decimal-reader overhead separately from link startup using a large valid profile.
    if args.baseline:
        profile.write_bytes(b'a b 10\n'*20000)
        timings = {'baseline': [], 'candidate': []}
        for _ in range(9):
            for label, linker in [('baseline', args.baseline.resolve()), ('candidate', candidate)]:
                before = time.perf_counter_ns()
                run([linker, '-shared', obj, '--call-graph-ordering-file='+str(profile),
                     '-o', root / (label+'.so')])
                timings[label].append((time.perf_counter_ns()-before)/1e6)
        print(json.dumps({'profile_edges':20000, 'milliseconds':timings,
                          'median_ms': {k:statistics.median(v) for k,v in timings.items()}}))
