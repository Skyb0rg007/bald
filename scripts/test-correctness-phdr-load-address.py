#!/usr/bin/env python3
"""Independent PHDR/LOADADDR policy and mapped data consumers, ELF32/64."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
from correctness_section_support import digest, execute_consumer, facts, tool_records, valid_loads, write_report


CASES = [
    ('no-phdr', 'none', '', '', '', ''),
    ('no-phdr-regions', 'none', '', '', 'AT>rom', 'AT>rom'),
    ('nonalloc-between', 'none', '', '', 'AT>rom', 'AT>rom'),
    ('one-inherited', 'one', '', '', '', ''),
    ('one-regions', 'one', '', '', 'AT>rom', 'AT>rom'),
    ('one-explicit', 'one', '', '', 'AT(0x800000)', 'AT(0x900000)'),
    ('one-first-at', 'one', '', 'AT(0x700000)', 'AT(0x800000)', 'AT(0x900000)'),
    ('phdr-at', 'one', 'AT(0x900000)', 'AT(0x900000)', 'AT(0xa00000)', 'AT(0xb00000)'),
    ('phdr-vs-section-at', 'one', 'AT(0x900000)', 'AT(0x700000)', 'AT(0x800000)', 'AT(0x900000)'),
    ('separate-loads', 'separate', '', '', '', ''),
    ('separate-regions', 'separate', '', '', 'AT>rom', 'AT(0xa00000)'),
    ('duplicate-loads', 'duplicate', '', 'AT(0x700000)', 'AT(0x800000)', 'AT(0x900000)'),
    ('last-selected-load', 'multiple', '', '', 'AT(0x800000)', 'AT(0xa00000)'),
    ('empty-tag-inheritance', 'empty', '', '', 'AT>rom', 'AT>rom'),
]


def script(case, mode, partial):
    name, grouping, phdr_at, first_at, probe_at, tail_at = case
    decls = ''
    tags = ['', '', '']
    empty = ''
    if grouping != 'none':
        decls = 'PHDRS { a PT_LOAD '+phdr_at+' FLAGS(5); '
        if grouping == 'duplicate':
            decls += 'a PT_LOAD FLAGS(5); '
        if grouping in ['separate', 'multiple']:
            decls += 'b PT_LOAD FLAGS(7); '
        decls += '} '
        tags = [':a', ':b' if grouping == 'separate' else ':b :a' if grouping == 'multiple' else '', ':a' if grouping == 'multiple' else '']
        if grouping == 'empty':
            empty = '.empty : { } :a '
            tags[0] = ''
    memory = 'MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 67108864 rom : ORIGIN = 0x800000, LENGTH = 67108864 } '
    text = 'ENTRY(_start) '+decls+memory+'SECTIONS { '+empty
    for section, address, at, tag in zip(['.text', '.probe', '.tail'], ['0x400000', '0x500000', '0x600000'], [first_at, probe_at, tail_at], tags):
        header = at if at.startswith('AT(') else ''
        trailer = at if at.startswith('AT>') else ''
        text += section+' '+address+' : '+header+' { *('+section+') } >ram '+trailer+' '+tag+' '
        if name == 'nonalloc-between' and section == '.probe':
            text += '.middle 0x580000 : { *(.middle) } '
    text += '} '+''.join('check_'+section[1:]+' = LOADADDR('+section+'); ' for section in ['.text', '.probe', '.tail'])
    # LLD -r's broader zero-address policy is an independently documented
    # adjacent limit: these are actual zero-VMA/LMA partial control scripts.
    if partial and mode == 'lld':
        for address in ['0x580000', '0x400000', '0x500000', '0x600000', '0x700000', '0x800000', '0x900000', '0xa00000', '0xb00000']:
            text = text.replace(address, '0')
    return text


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--qemu-i386', type=Path)
    ap.add_argument('--source', required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--bits', nargs='+', type=int, default=[32, 64])
    ap.add_argument('--routes', nargs='+', default=['direct', 'include', 'positional'])
    ap.add_argument('--phases', nargs='+', default=['final', 'partial'])
    ap.add_argument('--modes', nargs='+', default=['gnu', 'lld'])
    ap.add_argument('--cases', nargs='+')
    a = ap.parse_args()
    rows, failures = [], []
    with tempfile.TemporaryDirectory(prefix='bald-phdr-lma-') as directory:
        work = Path(directory)
        refs = {'gnu': Path('/usr/bin/ld'), 'lld': a.lld.absolute()}
        links = {}
        if a.bald:
            for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
                links[mode] = work/name
                links[mode].symlink_to(a.bald.resolve())
        def run(argv, cache='off'):
            argv = list(map(str, argv))
            r = subprocess.run(argv, cwd=work, capture_output=True, timeout=60, env={**os.environ, 'BALD_CACHE': cache})
            return dict(command=argv, status=r.returncode, stdout=r.stdout.decode(errors='backslashreplace'), stderr=r.stderr.decode(errors='backslashreplace'))
        for bits in a.bits:
            if bits == 64:
                code = 'movzbl probe(%rip),%eax;cmp $0x55,%eax;jne bad;movzbl tail(%rip),%eax;cmp $0x77,%eax;jne bad;mov $7,%edi;jmp finish;bad:mov $99,%edi;finish:mov $60,%eax;syscall'
            else:
                code = 'movzbl probe,%eax;cmp $0x55,%eax;jne bad;movzbl tail,%eax;cmp $0x77,%eax;jne bad;mov $7,%ebx;jmp finish;bad:mov $99,%ebx;finish:mov $1,%eax;int $0x80'
            assembly = '.globl _start\n.text\n_start:'+code+'\n.section .probe,"aw"\n.globl probe\nprobe:.byte 0x55\n.section .tail,"aw"\n.globl tail\ntail:.byte 0x77\n'
            (work/'entry.s').write_text(assembly)
            built = run(['clang', '-m'+str(bits), '-c', 'entry.s', '-o', 'entry.o'])
            assert built['status'] == 0, built
            (work/'middle.s').write_text('.section .middle,""\n.byte 0x22\n')
            built = run(['clang', '-m'+str(bits), '-c', 'middle.s', '-o', 'middle.o'])
            assert built['status'] == 0, built
            for mode in a.modes:
                for phase in a.phases:
                    partial = phase == 'partial'
                    for route in a.routes:
                        for case in CASES:
                            if a.cases and case[0] not in a.cases:
                                continue
                            # GNU's conflicting PHDR/section AT control makes an
                            # unusable physical image; LLD's valid control proves
                            # that PHDR AT does not replace section LOADADDR.
                            if mode == 'gnu' and case[0] == 'phdr-vs-section-at':
                                continue
                            text = script(case, mode, partial)
                            (work/'fragment.ld').write_text(text)
                            (work/'layout.ld').write_text('INCLUDE fragment.ld\n' if route == 'include' else text)
                            common = ['-m', 'elf_x86_64' if bits == 64 else 'elf_i386']+(['-r'] if partial else [])
                            common += ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                            common += ['entry.o']+(['middle.o'] if case[0] == 'nonalloc-between' else [])+['-o']
                            row = dict(case=case[0], mode=mode, phase=phase, route=route, bits=bits, script=text, assembly=assembly, auxiliary_nonalloc_assembly='.section .middle,""\n.byte 0x22\n' if case[0] == 'nonalloc-between' else None)
                            arms = ['reference', 'fresh', 'retained', 'null'] if a.bald else ['reference']
                            try:
                                for arm in arms:
                                    out = work/('retained' if arm in ['retained', 'null'] else arm)
                                    if arm != 'null':
                                        out.unlink(missing_ok=True)
                                    exe = refs[mode] if arm == 'reference' else links[mode]
                                    extra = [] if arm == 'reference' else ['--no-fork', '--threads=1']+([] if partial else ['--incremental'])
                                    result = run([exe, *extra, *common, out], str(work/'cache') if arm in ['retained', 'null'] else 'off')
                                    row[arm] = result
                                    assert result['status'] == 0 and out.exists(), row
                                    image = facts(out)
                                    valid_loads(image)
                                    result['facts'] = image
                                    result['load_addresses'] = {name:image['symbols']['check_'+name]['value'] for name in ['text', 'probe', 'tail']}
                                    result['sha256'] = digest(out)
                                    consumer = out
                                    if partial:
                                        consumer = work/(arm+'-consumer')
                                        result['final_link'] = run([refs[mode], '-m', 'elf_x86_64' if bits == 64 else 'elf_i386', '-e', '_start', out, '-o', consumer])
                                        assert result['final_link']['status'] == 0, row
                                    result['consumer'] = execute_consumer(consumer, bits, a.qemu_i386, run)
                                    if arm == 'reference':
                                        assert result['consumer']['status'] in ([7] if mode == 'lld' or partial else [7, 99]), row
                                        expected = result
                                    else:
                                        assert result['load_addresses'] == expected['load_addresses'], row
                                        assert result['consumer']['status'] == expected['consumer']['status'], row
                                        for section in ['.probe', '.tail']:
                                            for key in ['type', 'flags', 'size', 'align', 'bytes']+([] if partial else ['address']):
                                                assert image['sections'][section][key] == expected['facts']['sections'][section][key], (row, section, key)
                                        if arm == 'fresh':
                                            fresh = out.read_bytes()
                                        else:
                                            assert fresh == out.read_bytes(), row
                                            result['fresh_identical'] = True
                            except AssertionError as error:
                                row['failed'] = str(error)
                                failures.append({k:row[k] for k in ['case', 'mode', 'phase', 'route', 'bits']})
                            rows.append(row)
    report = dict(source=a.source, candidate_sha256=digest(a.bald) if a.bald else None, references=tool_records(refs, a.qemu_i386), pairs=len(rows), failures=failures, rows=rows)
    write_report(a.output, report)
    print(dict(pairs=len(rows), failures=len(failures)))
    assert not failures, failures[:20]


if __name__ == '__main__':
    main()
