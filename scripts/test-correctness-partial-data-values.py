#!/usr/bin/env python3
"""Partial expression width, typed section offsets and relocated native data."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct

BASE = runpy.run_path(str(Path(__file__).with_name('test-correctness-partial-orphan-counter.py')))
NAMES = ['prefix', 'absolute_prefix', 'begin', 'below', 'end_cursor', 'alias', 'provided', 'hidden', 'huge', 'negative', 'obj', 'lma_snapshot']
EXPRS = ['ADDR(.query)', 'LOADADDR(.query)', 'end_cursor', 'ABSOLUTE(end_cursor)', 'huge', 'negative', 'prefix', 'ABSOLUTE(prefix)', 'begin - 1', '(begin - 1) + 1', 'below', 'below + 1', 'obj', 'lma_snapshot']
BASE['elf'].__globals__['WANTED'] = NAMES
BASE['consume'].__globals__['BASES'].update({'.text': 0x500000, '.data': 0x501000, '.query': 0x503000, '.bss': 0x900000})


def inspect(path):
    data = path.read_bytes()
    wide = data[4] == 2
    off = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    size, count, strings = struct.unpack_from('<HHH', data, 58 if wide else 46)
    h = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', data, off + i * size) for i in range(count)]
    table = data[h[strings][4]:h[strings][4] + h[strings][5]]
    names = [table[s[0]:].split(b'\0', 1)[0].decode() for s in h]
    symbols = {}
    for index, section in enumerate(h):
        if section[1] != 2: continue
        st = h[section[6]]
        text = data[st[4]:st[4] + st[5]]
        symbols[index] = []
        for at in range(section[4], section[4] + section[5], section[9]):
            f = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', data, at)
            value, owner = (f[4], f[3]) if wide else (f[1], f[5])
            symbols[index].append((text[f[0]:].split(b'\0', 1)[0].decode(), value, names[owner] if 0 < owner < len(h) else str(owner)))
    relocs = []
    for section in h:
        if section[1] not in [4, 9] or names[section[7]] != '.ptrs': continue
        target = h[section[7]]
        for at in range(section[4], section[4] + section[5], section[9]):
            if wide:
                offset, info, addend = struct.unpack_from('<QQq', data, at)
                sym, kind = info >> 32, info & 0xffffffff
            else:
                offset, info = struct.unpack_from('<II', data, at)
                sym, kind = info >> 8, info & 255
                addend = struct.unpack_from('<i', data, at + 8)[0] if section[1] == 4 else struct.unpack_from('<I', data, target[4] + offset)[0]
            _, value, owner = symbols[section[6]][sym]
            relocs.append((offset, kind, owner, (value + addend) & ((1 << (64 if wide else 32)) - 1)))
    query = h[names.index('.query')]
    return {'elf': BASE['elf'](path), 'query_hex': data[query[4]:query[4] + query[5]].hex(), 'relocations': sorted(relocs)}


def consume(image, reference, bits, work, qemu):
    BASE['consume'](image, reference['elf'], bits, work, qemu, NAMES)
    # Extend the independent GNU consumer to read every serialized QUAD too.
    payload = bytes.fromhex(reference['query_hex'])
    checks = ''.join(f'cmpl ${struct.unpack_from("<I", payload, at)[0]},query+{at}\njne bad\n' for at in range(0, len(payload), 4))
    code = (work / 'verify.s').read_text()
    success = 'mov $7,%edi' if bits == 64 else 'mov $7,%ebx'
    (work / 'verify.s').write_text(code.replace(success, checks + success, 1))
    run = BASE['run']
    assert run(['as', '--' + str(bits), 'verify.s', '-o', 'verify.o'], work)['status'] == 0
    assert run(['/usr/bin/ld', '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-e', 'verify', '-T', 'consumer.ld', image.name, 'verify.o', '-o', 'native'], work)['status'] == 0
    result = run(([qemu] if bits == 32 else []) + [work / 'native'], work)
    assert result['status'] == 7, result
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--qemu-i386', type=Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--modes', nargs='+', choices=['gnu', 'lld'], default=['gnu', 'lld'])
    p.add_argument('--info-tail', action='store_true')
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    if args.info_tail:
        NAMES.extend(['info_begin', 'info_end', 'info_abs'])
        EXPRS.extend(['info_begin', 'info_end', 'info_abs', 'ADDR(.info)', 'LOADADDR(.info)'])
        BASE['consume'].__globals__['BASES']['.info'] = 0xa00000
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    rows = []
    for mode, tool in [('gnu', Path('/usr/bin/ld')), ('lld', args.lld.absolute())]:
        if mode not in args.modes: continue
        driver = root / ('ld' if mode == 'gnu' else 'ld.lld')
        if args.bald:
            driver.unlink(missing_ok=True)
            driver.symlink_to(args.bald.resolve())
        for bits in [32, 64]:
            for route in ['direct', 'include', 'positional']:
                work = root / f'{mode}-{bits}-{route}'
                work.mkdir(exist_ok=True)
                pointer = '.long' if bits == 32 else '.quad'
                assembly = '.text\n.globl _start\n_start:mov $1,%eax;mov $7,%ebx;int $0x80\n.data\n.globl obj\nobj:.long 7\n.section .ptrs,"aw"\n.globl pointers\npointers:\n' + '\n'.join(pointer + ' ' + name for name in NAMES) + '\n.section .note.GNU-stack,"",@progbits\n'
                (work / 'entry.s').write_text(assembly)
                assert BASE['run'](['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], work)['status'] == 0
                (work / 'empty.ld').write_text('SECTIONS {}')
                for edit, (cursor, delta, huge) in enumerate([(0x300123, 0, 0x100000001), (0x509123, 4096, 0x200000003), (0x300123, 0, 0x100000001)]):
                    info = '.info 0x880123 (INFO) : { info_begin = .; info_abs = ABSOLUTE(.); BYTE(7); info_end = .; }' if args.info_tail else ''
                    script = f'prefix = . + {delta}; absolute_prefix = ABSOLUTE(prefix); SECTIONS {{ .text 0x400000 : {{ *(.text) }} .data 0x400100 : {{ *(.data) }} .query 0x401000 : AT(0x700000) {{ query = .; begin = .; ' + ''.join('QUAD(' + e + ');' for e in EXPRS) + f' }} .ptrs 0x402000 : {{ *(.ptrs) }} . = {cursor}; {info} }} end_cursor = .; alias = end_cursor; PROVIDE(provided = end_cursor); HIDDEN(hidden = end_cursor); below = begin - 1; huge = ABSOLUTE({huge}); negative = ABSOLUTE(-2); lma_snapshot = LOADADDR(.query);'
                    (work / 'body.ld').write_text(script)
                    (work / 'layout.ld').write_text('INCLUDE body.ld' if route == 'include' else script)
                    flags = ['-T', 'empty.ld', 'layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                    row = {'mode': mode, 'bits': bits, 'route': route, 'edit': edit, 'script': script, 'assembly': assembly}
                    rows.append(row)
                    arms = [('reference', tool)] + ([('fresh', driver), ('retained', driver), ('warm', driver)] if args.bald else [])
                    for label, linker in arms:
                        try:
                            image = work / ('retained' if label == 'warm' else label)
                            if label not in ['retained', 'warm']: image.unlink(missing_ok=True)
                            worker = (['--threads=1'] if mode == 'lld' else []) if label == 'reference' else ['--no-fork', '--threads=1'] + (['--incremental', '--stats'] if label in ['retained', 'warm'] else [])
                            result = BASE['run']([linker, *worker, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-r', *flags, 'entry.o', '-o', image.name], work, work / 'cache' if label in ['retained', 'warm'] else '0')
                            row[label] = result
                            assert result['status'] == 0, result
                            result.update(inspect(image))
                            result['sha256'] = hashlib.sha256(image.read_bytes()).hexdigest()
                            expected = row['reference']
                            result['native'] = consume(image, expected, bits, work, args.qemu_i386)
                            for field in ['query_hex', 'relocations']:
                                assert result[field] == expected[field], (field, result[field], expected[field])
                            assert result['elf']['symbols'] == expected['elf']['symbols'], result
                            if label in ['retained', 'warm']:
                                cache = work / 'cache'
                                result['cache_bytes'] = cache.stat().st_size if cache.is_file() else sum(f.stat().st_size for f in cache.rglob('*') if f.is_file())
                                assert result['cache_bytes'] > 0
                                assert result['sha256'] == row['fresh']['sha256']
                        except AssertionError as error:
                            row[label]['failure'] = str(error)[-6000:]
                            print('FAILED', mode, bits, route, edit, label, flush=True)
    failures = sum('failure' in arm for r in rows for arm in r.values() if isinstance(arm, dict))
    report = {'source': args.source, 'candidate_sha256': hashlib.sha256(args.bald.read_bytes()).hexdigest() if args.bald else None, 'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'expected_rows': len(args.modes) * 18, 'info_tail': args.info_tail, 'rows': rows, 'failures': failures, 'passed': failures == 0 and len(rows) == len(args.modes) * 18, 'reference_only': not args.bald}
    with gzip.open(root / 'results.json.gz', 'wt') as output: json.dump(report, output, indent=2)
    print({'rows': len(rows), 'failures': failures}, flush=True)
    raise SystemExit(not report['passed'])


if __name__ == '__main__':
    main()
