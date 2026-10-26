#!/usr/bin/env python3
"""Check LLD nonallocated placement, current owner and late data in both classes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from correctness_elf_facts import elf
from reference_lld import reference_lld


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, cwd, cache='off'):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=60,
                            env=dict(os.environ, BALD_CACHE=cache, RAYON_NUM_THREADS='1'))
    return dict(command=command, status=result.returncode, stderr_hex=result.stderr.hex(),
                null_link_observed=b'null-link' in result.stderr)


def observe(path, partial, bits, qemu, work):
    result = elf(path)
    names = ['inside', 'inside_abs', 'inside_end', 'after', 'alias', 'provided',
             'hidden', 'absolute', 'outside_addr', 'outside_load', 'tail_symbol']
    symbols = {name: {k: v for k, v in result['symbols'][name].items() if k != 'section_index'}
               for name in names}
    info = {k: v for k, v in result['sections']['.info'].items() if k != 'index'}
    payload = bytes.fromhex(result['sections']['.query']['bytes_hex'])
    observed = dict(elf_class=result['elf_class'], type=result['type'], symbols=symbols,
                    info=info, query=list(struct.unpack('<' + 'Q' * 13, payload)),
                    query_hex=payload.hex())
    if not partial:
        engine = [qemu] if bits == 32 else []
        observed['execution'] = 'qemu-i386' if engine else 'native-x86_64'
        observed['execution_exit'] = run([*engine, path], work)['status']
        assert observed['execution_exit'] == 7
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--qemu-i386', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=False)
    candidate = args.bald.resolve()
    reference = Path(reference_lld('ld.lld'))
    report = dict(source=args.build_source, candidate_sha256=digest(candidate),
                  harness_sha256=digest(__file__), reference_sha256=digest(reference),
                  qemu_sha256=digest(args.qemu_i386), expected_cases=8, rows=[])
    for bits in [32, 64]:
        for partial in [False, True]:
            for address in ['', '0x880123']:
                label = f'{bits}-{"partial" if partial else "full"}-{"explicit" if address else "implicit"}'
                work = args.work / label
                work.mkdir()
                (work / 'ld.lld').symlink_to(candidate)
                code = 'mov $7,%ebx; mov $1,%eax; int $0x80' if bits == 32 else 'mov $7,%edi; mov $60,%eax; syscall'
                (work / 'entry.s').write_text('.globl _start\n.text\n_start: ' + code + '\n')
                assert run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], work)['status'] == 0
                assert run(['objcopy', '--remove-section=.data', '--remove-section=.bss', 'entry.o'], work)['status'] == 0
                expressions = ['ADDR(.info)', 'LOADADDR(.info)', 'inside', 'inside_abs', 'inside_end',
                               'after', 'alias', 'provided', 'hidden', 'absolute', 'outside_addr',
                               'outside_load', 'tail_symbol']
                body = ' '.join('QUAD(' + expr + ');' for expr in expressions)
                script = ('MEMORY { RAM (rwx) : ORIGIN = 0x400000, LENGTH = 0x1000000 } '
                          'SECTIONS { .text 0x400000 : { *(.text) } >RAM .query 0x401000 : { ' + body +
                          ' } >RAM .info ' + address + ' (INFO) : { inside = .; inside_abs = ABSOLUTE(.); '
                          'BYTE(7); inside_end = .; } after = .; alias = after; PROVIDE(provided = after); '
                          'HIDDEN(hidden = after); absolute = ABSOLUTE(.); outside_addr = ADDR(.info); '
                          'outside_load = LOADADDR(.info); .tail 0x402000 : { BYTE(7); } >RAM tail_symbol = .; }')
                (work / 'layout.ld').write_text(script)
                row = dict(label=label, bits=bits, partial=partial, address=address,
                           script_hex=script.encode().hex(), actors={}, errors=[])
                actors = [('reference', reference, 'off', 'reference'),
                          ('fresh', work / 'ld.lld', 'off', 'fresh'),
                          ('cache-first', work / 'ld.lld', 'cache', 'retained'),
                          ('cache-repeat', work / 'ld.lld', 'cache', 'retained')]
                images = {}
                for actor, linker, cache, output in actors:
                    limits = ['--threads=1'] if actor == 'reference' else ['--no-fork', '--threads=1', '--stats']
                    flags = (['-m', 'elf_i386'] if bits == 32 else []) + (['-r'] if partial else [])
                    path = work / output
                    record = run([linker, *limits, *flags, '-T', 'layout.ld', 'entry.o', '-o', path], work, cache)
                    if record['status'] == 0:
                        record['observed'] = observe(path, partial, bits, args.qemu_i386, work)
                        record['image_sha256'] = digest(path)
                        images[actor] = path.read_bytes()
                    else:
                        row['errors'].append(actor + ': link failed')
                    row['actors'][actor] = record
                    if actor != 'reference' and record.get('observed') != row['actors']['reference'].get('observed'):
                        row['errors'].append(actor + ': metadata/data differs')
                if any(images.get(actor) != images.get('fresh') for actor in ['cache-first', 'cache-repeat']):
                    row['errors'].append('fresh/retained bytes differ')
                row['matches'] = not row['errors']
                report['rows'].append(row)
    report['actual_cases'] = len(report['rows'])
    report['mismatches'] = sum(not row['matches'] for row in report['rows'])
    assert report['actual_cases'] == report['expected_cases']
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ['actual_cases', 'mismatches', 'candidate_sha256']}))
    for row in report['rows']:
        if not row['matches']:
            print(row['label'], row['errors'])
    return bool(report['mismatches'])


if __name__ == '__main__':
    raise SystemExit(main())
