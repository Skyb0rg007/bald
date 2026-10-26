#!/usr/bin/env python3
"""Compare complete Mach-O links for size/protection option grammar.

Run with the pinned toolchain on PATH:
  python3 scripts/discover-macho-option-grammar.py --bald PATH --output DIR
The script records discrepancies; it is a discovery runner, not a repair test.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from reference_lld import reference_lld


def run(argv):
    p = subprocess.run(list(map(str, argv)), capture_output=True, timeout=30,
                       env=dict(os.environ, BALD_CACHE='off'))
    return {'argv': list(map(str, argv)), 'status': p.returncode,
            'stdout': p.stdout.decode(errors='replace'),
            'stderr': p.stderr.decode(errors='replace')}


def decode(path):
    data = path.read_bytes()
    assert struct.unpack_from('<I', data)[0] == 0xfeedfacf
    result = {'segments': [], 'sections': []}
    at = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, at)
        assert size >= 8 and at + size <= len(data)
        if cmd == 0x19:
            name = data[at+8:at+24].split(b'\0')[0].decode()
            addr, length, off, filesz, maximum, initial, count, flags = struct.unpack_from('<QQQQiiII', data, at+24)
            result['segments'].append([name, addr, length, maximum, initial, flags])
            for i in range(count):
                s = at + 72 + 80*i
                section = data[s:s+16].split(b'\0')[0].decode()
                address, length, offset, align = struct.unpack_from('<QQII', data, s+32)
                result['sections'].append([name, section, address, length, align])
        at += size
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    candidate = args.bald.resolve()
    reference = reference_lld('ld64.lld')
    evidence = {'revision': run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(),
                'candidate': str(candidate),
                'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
                'reference_version': run([reference, '--version']),
                'clang_version': run(['clang', '--version']),
                'rust_version': run(['rustc', '-Vv']),
                'source_sha256': {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in [
                    'crates/bald-args-parse-macho/src/lib.rs',
                    'crates/bald-args-values/src/lib.rs']}, 'cases': [], 'providers': {}}
    cases = []
    for option, value in [('-headerpad', '20'), ('-pagezero_size', '1000'),
                          ('-sectalign', '10')]:
        for spelling in [value, '0x'+value, '0X'+value, '+'+value, 'z'+value]:
            extra = [option, '__TEXT', '__text', spelling] if option == '-sectalign' else [option, spelling]
            cases.append(('size', option+'_'+spelling, extra))
    # Absent target section prevents large virtual/file allocations. LLD's
    # sectalign grammar uses a 32-bit value before power-of-two validation.
    for value in ['80000000', '100000000', '10000000000']:
        cases.append(('size', 'absent_alignment_'+value,
                      ['-sectalign', '__DATA', '__absent', value]))
    for value in ['r', 'rw', 'rwx', '-', '', 'r-x', 'rw-', '-r',
                  'none', 'NONE', 'R', 'RW', 'RX', 'q']:
        cases.append(('protection', 'segprot_'+repr(value), ['-segprot', '__DATA', value, value]))
    for arch in ['x86_64', 'arm64']:
        source = root / (arch+'.s')
        source.write_text('.text\n.globl _main\n_main: ret\n.data\n.globl _value\n_value: .quad 7\n')
        obj = source.with_suffix('.o')
        compile_result = run(['clang', '--target='+arch+'-apple-macos11', '-c', source, '-o', obj])
        assert compile_result['status'] == 0, compile_result
        libdir = root / arch
        libdir.mkdir(exist_ok=True)
        provider = run([reference, '-arch', arch, '-dylib', '-platform_version', 'macos',
                        '11', '11', '-install_name', '/usr/lib/libSystem.B.dylib',
                        obj, '-o', libdir/'libSystem.dylib'])
        assert provider['status'] == 0, provider
        evidence['providers'][arch] = {'compile': compile_result, 'link': provider}
        for index, (family, label, extra) in enumerate(cases):
            record = {'arch': arch, 'family': family, 'label': label, 'flags': extra}
            for name, binary in [('candidate', candidate), ('reference', reference)]:
                out = root / f'{arch}-{index}-{name}.macho'
                out.unlink(missing_ok=True)
                common = ['-arch', arch, '-platform_version', 'macos', '11', '11',
                          '-e', '_main', '-no_uuid', '-L', libdir, '-lSystem']
                flags = ['--no-fork', '--threads=1'] if name == 'candidate' else []
                result = run([binary, *flags, *common, *extra, obj, '-o', out])
                result['output_exists'] = out.exists()
                if result['status'] == 0:
                    result['image'] = decode(out)
                record[name] = result
            record['acceptance_mismatch'] = (record['candidate']['status'] == 0) != (record['reference']['status'] == 0)
            evidence['cases'].append(record)
    evidence['summary'] = {family: {
        'cases': sum(c['family'] == family for c in evidence['cases']),
        'mismatches': sum(c['family'] == family and c['acceptance_mismatch'] for c in evidence['cases'])}
        for family in ['size', 'protection']}
    (root/'evidence.json').write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps(evidence['summary'], indent=2))
    for c in evidence['cases']:
        if c['acceptance_mismatch']:
            print(c['arch'], c['label'], c['candidate']['status'], c['reference']['status'])


if __name__ == '__main__':
    main()
