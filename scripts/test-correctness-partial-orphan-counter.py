#!/usr/bin/env python3
"""Reference/fresh/retained partial orphan ordering and typed script offsets."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

WANTED = ['pre', 'marker', 'alias', 'provided', 'hidden', 'post', 'qaddr', 'qlma', 'qlma_after']
BASES = {'.text': 0x400000, '.after': 0x500000, '.ptrs': 0x600000, '.check': 0x700000, '.ov1': 0x800000, '.ov2': 0x900000}


def run(command, cwd, cache='0'):
    r = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True, timeout=90,
                       env={**os.environ, 'BALD_CACHE': str(cache), 'RAYON_NUM_THREADS': '1'})
    return {'command': list(map(str, command)), 'status': r.returncode, 'stderr_hex': r.stderr.hex(), 'stdout_hex': r.stdout.hex()}


def elf(path):
    data = path.read_bytes()
    wide = data[4] == 2
    off = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58 if wide else 46)
    h = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', data, off + i * size) for i in range(count)]
    n = h[names]
    strings = data[n[4]:n[4] + n[5]]
    name = lambda i: strings[h[i][0]:].split(b'\0', 1)[0].decode()
    sections = {name(i): {'address': s[3], 'size': s[5]} for i, s in enumerate(h)}
    symbols = {}
    for section in h:
        if section[1] != 2:
            continue
        s = h[section[6]]
        table = data[s[4]:s[4] + s[5]]
        for at in range(section[4], section[4] + section[5], section[9]):
            f = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', data, at)
            symbol = table[f[0]:].split(b'\0', 1)[0].decode()
            value, index, info, visibility = (f[4], f[3], f[1], f[2]) if wide else (f[1], f[5], f[3], f[4])
            if symbol in WANTED:
                symbols[symbol] = {'value': value, 'section': name(index) if 0 < index < len(h) else 'ABS' if index == 0xfff1 else str(index), 'binding': info >> 4, 'type': info & 15, 'visibility': visibility & 3}
    return {'symbols': symbols, 'sections': sections}


def consume(image, expected, bits, work, qemu, names=None):
    code = '.section .check,"ax"\n.globl verify\nverify:\n' + ('movabs $pointers,%rax\n' if bits == 64 else 'mov $pointers,%esi\n')
    for index, name in enumerate(names or ['marker', 'alias', 'provided', 'hidden']):
        symbol = expected['symbols'][name]
        value = ((0 if symbol['section'] == 'ABS' else BASES[symbol['section']]) + symbol['value']) & ((1 << bits) - 1)
        code += (f'movabs ${value},%rdx\ncmp %rdx,{index * 8}(%rax)\n' if bits == 64 else f'cmpl ${value},{index * 4}(%esi)\n') + 'jne bad\n'
    code += ('mov $7,%edi\nmov $60,%eax\nsyscall\nbad:mov $11,%edi\nmov $60,%eax\nsyscall\n' if bits == 64 else 'mov $7,%ebx\nmov $1,%eax\nint $0x80\nbad:mov $11,%ebx\nmov $1,%eax\nint $0x80\n')
    code += '.section .note.GNU-stack,"",@progbits\n'
    (work / 'verify.s').write_text(code)
    assert run(['as', '--' + str(bits), 'verify.s', '-o', 'verify.o'], work)['status'] == 0
    (work / 'consumer.ld').write_text('SECTIONS { ' + ' '.join(f'{name} {base} : {{ *({name}) }}' for name, base in BASES.items()) + ' }')
    result = run(['/usr/bin/ld', '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-e', 'verify', '-T', 'consumer.ld', image.name, 'verify.o', '-o', 'native'], work)
    assert result['status'] == 0, result
    result = run(([qemu] if bits == 32 else []) + [work / 'native'], work)
    assert result['status'] == 7, result
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--qemu-i386', type=Path, required=True)
    p.add_argument('--smoke', action='store_true')
    p.add_argument('--reference-only', action='store_true')
    p.add_argument('--no-consumers', action='store_true')
    args = p.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    rows = []
    for mode, ref in [('gnu', Path('/usr/bin/ld')), ('lld', args.lld.absolute())]:
        driver = root / ('ld' if mode == 'gnu' else 'ld.lld')
        driver.unlink(missing_ok=True)
        driver.symlink_to(args.bald.resolve())
        for bits in [32, 64]:
            for base in ([0] if args.smoke else [0, 0x1000]):
                for query in [False, True]:
                    for overlay in [False, True]:
                        for orphans in ([True] if args.smoke else [False, True]):
                            for route in (['direct'] if args.smoke else ['direct', 'include']):
                                work = root / f'{mode}-{bits}-{base}-{query}-{overlay}-{orphans}-{route}'
                                work.mkdir(exist_ok=True)
                                pointer = '.quad' if bits == 64 else '.long'
                                assembly = '.globl _start\n.text\n_start:mov $1,%eax;mov $7,%ebx;int $0x80\n.section .ptrs,"aw"\n.globl pointers\npointers:\n' + '\n'.join(pointer + ' ' + name for name in ['marker', 'alias', 'provided', 'hidden']) + '\n.section .note.GNU-stack,"",@progbits\n'
                                if orphans:
                                    assembly += '.section .ov1,"a"\n.byte 1,2,3\n.section .ov2,"a"\n.byte 4,5\n'
                                (work / 'entry.s').write_text(assembly)
                                assert run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], work)['status'] == 0
                                for edit, anchor in enumerate(['back'] if args.smoke else ['normal', 'back', 'forward', 'normal']):
                                    reset = '' if anchor == 'normal' else '. = ' + ('0' if anchor == 'back' else '0x2000') + '; '
                                    script = f'SECTIONS {{ . = {base}; .text : {{ *(.text) }} /DISCARD/ : {{ *(.data .bss) }} pre = .; {reset}'
                                    script += 'OVERLAY . : {} ' if overlay else ''
                                    script += 'marker = .; alias = marker; PROVIDE(provided = marker); HIDDEN(hidden = marker); .after marker : { BYTE(0x42) } post = .; .ptrs 0x3000 : { *(.ptrs) } }'
                                    if query:
                                        script += ' qaddr = ABSOLUTE(ADDR(.text)); qlma = LOADADDR(.text); qlma_after = LOADADDR(.after);'
                                    (work / 'body.ld').write_text(script)
                                    (work / 'layout.ld').write_text('INCLUDE body.ld' if route == 'include' else script)
                                    row = dict(mode=mode, bits=bits, base=base, query=query, overlay=overlay, orphans=orphans, route=route, edit=edit, anchor=anchor, script=script, assembly=assembly)
                                    rows.append(row)
                                    try:
                                        previous = (work / 'retained').read_bytes() if (work / 'retained').exists() else None
                                        for label, tool in ([('reference', ref)] if args.reference_only else [('reference', ref), ('fresh', driver), ('retained', driver)]):
                                            image = work / label
                                            if label != 'retained': image.unlink(missing_ok=True)
                                            flags = (['--threads=1'] if mode == 'lld' else []) if label == 'reference' else ['--threads=1', '--no-fork']
                                            result = run([tool, *flags, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-r', '-u', 'provided', '-T', 'layout.ld', 'entry.o', '-o', label], work, work / 'cache' if label == 'retained' else '0')
                                            row[label] = result
                                            if result['status'] == 0:
                                                result['elf'] = elf(image)
                                                result['sha256'] = hashlib.sha256(image.read_bytes()).hexdigest()
                                                if label == 'reference' and not args.no_consumers: consume(image, result['elf'], bits, work, args.qemu_i386)
                                                if label != 'reference' and not args.no_consumers: consume(image, row['reference']['elf'], bits, work, args.qemu_i386)
                                                result['native_exit'] = 7 if not args.no_consumers else None
                                            else:
                                                assert label == 'retained' and (not image.exists() or image.read_bytes() == previous), result
                                        if args.reference_only:
                                            assert row['reference']['status'] == 0, row
                                            continue
                                        assert row['reference']['status'] == row['fresh']['status'] == row['retained']['status'] == 0, row
                                        for label in ['fresh', 'retained']:
                                            assert row[label]['elf']['symbols'] == row['reference']['elf']['symbols'], row
                                            for name in ['.text', '.after', '.ptrs']:
                                                assert row[label]['elf']['sections'][name] == row['reference']['elf']['sections'][name], row
                                        assert row['fresh']['sha256'] == row['retained']['sha256'], row
                                    except AssertionError as error:
                                        row['failure'] = str(error)
                                        print('FAILED', mode, bits, base, query, overlay, orphans, route, edit, flush=True)
    report = {'source': args.source, 'reference_only': args.reference_only, 'candidate_sha256': None if args.reference_only else hashlib.sha256(args.bald.read_bytes()).hexdigest(), 'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'rows': rows, 'passed': not any('failure' in row for row in rows)}
    with gzip.open(root / 'results.json.gz', 'wt') as output: json.dump(report, output, indent=2)
    print({'pairs': len(rows), 'failures': sum('failure' in row for row in rows)}, flush=True)
    raise SystemExit(not report['passed'])


if __name__ == '__main__':
    main()
