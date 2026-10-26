#!/usr/bin/env python3
"""Regress the GNU PHDR LMA-hole failure independently of the frozen phase cohort."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess

from elf_facts import Elf


ASSEMBLY = ('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
            '.section .probe,"aw"\n.byte 0x55\n'
            '.section .ov1,"a"\n.byte 1,2,3\n.section .ov2,"a"\n.byte 4,5\n')
SCRIPT = ('PHDRS { text PT_LOAD FLAGS(5); aux PT_NULL; } '
          'MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x200000 '
          'rom : ORIGIN = 0x800000, LENGTH = 0x200000 } '
          'SECTIONS { .text : { *(.text) } >ram :text '
          '/DISCARD/ : { *(.data .bss .ov1 .ov2) } '
          '.probe 0x500000 : { *(.probe) } AT>rom }')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, cache=True):
    env = os.environ.copy()
    if cache:
        env.pop('BALD_CACHE', None)
    else:
        env['BALD_CACHE'] = 'off'
    command = list(map(str, command))
    p = subprocess.run(command, capture_output=True, env=env, timeout=60)
    return dict(command=command, status=p.returncode,
                stdout=p.stdout.decode(errors='backslashreplace'),
                stderr=p.stderr.decode(errors='backslashreplace'))


def inspect(image):
    data = image.read_bytes()
    elf = Elf(data)
    text = next(s for s in elf.sections if s['name'] == '.text')
    return dict(elf64=elf.is64, machine=elf.machine, type=elf.type, entry=elf.entry,
                phnum=elf.phnum, headers=elf.segments,
                active_text=data[text['offset']:text['offset'] + 12].hex(),
                text=data[text['offset']:text['offset'] + text['size']].hex(),
                loads=[digest_bytes(data[h['offset']:h['offset'] + h['filesz']])
                       for h in elf.segments if h['type'] == 1])


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def link(tool, image, script, obj, incremental, candidate, cache=True):
    command = [tool, '--build-id=none']
    if candidate:
        command += ['--no-fork', '--threads=1']
        if incremental:
            command += ['--incremental']
    record = run([*command, '-T', script, obj, '-o', image], cache=cache)
    record['published'] = image.exists()
    if record['status'] == 0:
        record['sha256'] = digest(image)
        record['elf'] = inspect(image)
        record['valid_load_sizes'] = all(h['filesz'] <= h['memsz'] for h in record['elf']['headers'] if h['type'] == 1)
        record['native'] = run([image])
    return record


def comparable(elf, incremental):
    if not incremental:
        return elf
    result = {key: value for key, value in elf.items() if key not in ['text', 'loads']}
    text_size = len(bytes.fromhex(elf['text']))
    result['headers'] = [dict(header) for header in elf['headers']]
    for header in result['headers']:
        if header['type'] == 1 and header['filesz'] == text_size:
            # NOBITS contributes no file tail: reservation extends the code's
            # file extent by exactly its preserved baseline NOP slot count.
            header['filesz'] -= text_size - 12
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--candidate', type=Path, required=True)
    ap.add_argument('--baseline', type=Path, required=True)
    ap.add_argument('--source', required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'reproducer.py').write_bytes(Path(__file__).read_bytes())
    tools = {'reference': Path('/usr/bin/ld'), 'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = dict(source=args.source, assembly=ASSEMBLY, original_script=SCRIPT,
                  tools={label: dict(path=str(p), sha256=digest(p), version=run([p, '--version'])) for label, p in tools.items()}, cases=[])
    for nobits in [False, True]:
        asm, obj = out / f'entry-{int(nobits)}.s', out / f'entry-{int(nobits)}.o'
        asm.write_text(ASSEMBLY.replace('.section .probe,"aw"\n.byte 0x55', '.section .probe,"aw",@nobits\n.zero 1') if nobits else ASSEMBLY)
        assert run(['as', asm, '-o', obj])['status'] == 0
        for route in ['direct', 'include']:
            for incremental in [False, True]:
                directory = out / f'{int(nobits)}-{route}-{int(incremental)}'
                directory.mkdir()
                script, child = directory / 'layout.ld', directory / 'child.ld'
                for state, rom in [('initial', '0x800000'), ('edit', '0x900000'), ('restored', '0x800000')]:
                    text = SCRIPT.replace('0x800000', rom)
                    child.write_text(text)
                    script.write_text(text if route == 'direct' else f'INCLUDE "{child}"\n')
                    row = dict(nobits=nobits, route=route, incremental=incremental, state=state,
                               script=script.read_text(), included_script=text, object_sha256=digest(obj), records={})
                    for label, tool in tools.items():
                        image = directory / label
                        if label == 'reference':
                            image.unlink(missing_ok=True)
                        record = link(tool, image, script, obj, incremental, label != 'reference')
                        if label != 'reference':
                            scratch = directory / (label + '-fresh')
                            scratch.unlink(missing_ok=True)
                            record['fresh'] = link(tool, scratch, script, obj, incremental, True, cache=False)
                            record['fresh_identical'] = (record['status'] == record['fresh']['status'] == 0 and
                                                         record['sha256'] == record['fresh']['sha256'])
                        row['records'][label] = record
                    ref = row['records']['reference']
                    assert ref['status'] == 0 and ref['valid_load_sizes'] and ref['native']['status'] == 7, ref
                    # --incremental reserves NOP slots in .text. Preserve exact
                    # GNU headers and active code, and compare the full payload
                    # against the baseline using the same reservation option.
                    row['matched_option_payloads'] = (row['records']['baseline'].get('elf') == row['records']['candidate'].get('elf'))
                    row['matches'] = row['matched_option_payloads'] and all(
                        r['status'] == 0 and r['valid_load_sizes'] and r['native']['status'] == 7 and
                        comparable(r['elf'], incremental) == comparable(ref['elf'], incremental) and r.get('fresh_identical', True)
                        for r in row['records'].values())
                    report['cases'].append(row)
    report['mismatches'] = sum(not row['matches'] for row in report['cases'])
    (out / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"{len(report['cases'])} physical-hole states; {report['mismatches']} mismatches")
    raise SystemExit(bool(report['mismatches']))


if __name__ == '__main__':
    main()
