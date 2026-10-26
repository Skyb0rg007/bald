#!/usr/bin/env python3
"""Independent complete-link grammar oracle and shipping repair qualification."""
import argparse
import gzip
import hashlib
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def facts(p):
    b = p.read_bytes()
    wide = b[4] == 2
    offset = struct.unpack_from('<Q' if wide else '<I', b, 40 if wide else 32)[0]
    stride, count, labels = struct.unpack_from('<HHH', b, 58 if wide else 46)
    fmt = '<IIQQQQIIQQ' if wide else '<IIIIIIIIII'
    h = [struct.unpack_from(fmt, b, offset + i * stride) for i in range(count)]
    strings = b[h[labels][4]:h[labels][4] + h[labels][5]]
    sections, symbols = {}, {}
    for sh in h:
        name = strings[sh[0]:].split(b'\0', 1)[0].decode(errors='backslashreplace')
        sections[name] = dict(type=sh[1], flags=sh[2], address=sh[3], size=sh[5], align=sh[8],
                              bytes=(b[sh[4]:sh[4] + sh[5]].hex() if sh[1] != 8 else 'NOBITS'))
        if sh[1] == 2:
            st = h[sh[6]]
            names = b[st[4]:st[4] + st[5]]
            for at in range(sh[4], sh[4] + sh[5], sh[9]):
                if wide:
                    n, info, other, index, value, size = struct.unpack_from('<IBBHQQ', b, at)
                else:
                    n, value, size, info, other, index = struct.unpack_from('<IIIBBH', b, at)
                label = names[n:].split(b'\0', 1)[0].decode(errors='backslashreplace')
                if label:
                    symbols[label] = dict(value=value, index=index, binding=info >> 4, visibility=other)
    return dict(sections=sections, symbols=symbols)


def scripts():
    # Every grammar fixture has a separate runnable .text and harmless test data.
    prefix = 'PHDRS { text PT_LOAD FLAGS(5); aux PT_NULL; } '
    memory = 'MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x200000 rom : ORIGIN = 0x800000, LENGTH = 0x200000 } '
    base = 'SECTIONS { . = 0x400000; .text : { *(.text) } /DISCARD/ : { *(.data .bss .ov1 .ov2) } '
    trailer_base = prefix + memory + 'SECTIONS { .text : { *(.text) } >ram :text /DISCARD/ : { *(.data .bss .ov1 .ov2) } .probe 0x500000 : { *(.probe) } '
    atoms = ['>ram', 'AT>rom', ':text', '=0x90']
    for n in range(5):
        for sequence in itertools.product(atoms, repeat=n):
            trailer = ' '.join(sequence)
            yield 'trailer-' + str(n) + '-' + '-'.join(str(atoms.index(t)) for t in sequence), trailer_base + trailer + ' }', ['.probe']
    for header in ['', 'AT(0x800000)', 'ALIGN(16)', 'SUBALIGN(8)', 'AT(0x800000) ALIGN(16) SUBALIGN(8)',
                   'ALIGN(16) ALIGN(16)', 'ALIGN(16) ALIGN(32)', 'AT(1) AT(2)', 'SUBALIGN(4) SUBALIGN(4)',
                   'ALIGN(16) AT(1)', 'SUBALIGN(8) ALIGN(16)', 'ONLY_IF_RO ALIGN(16)']:
        yield 'header-' + header, base + '.probe 0x500000 : ' + header + ' { *(.probe) } }', ['.probe']
    for before in ['(NOLOAD)', '(NOLOAD) (NOLOAD)', '(READONLY)', '(READONLY) (READONLY)',
                   '(READONLY (TYPE = 1))', '(TYPE = 1)', '(TYPE = 1) (TYPE = 1)',
                   '(NOLOAD) (TYPE = 1)', '(DSECT)', '(COPY)', '(INFO)']:
        yield 'modifier-' + before, base + '.probe 0x500000 ' + before + ' : { *(.probe) } }', ['.probe']
    overlay_atoms = ['NOCROSSREFS', 'AT(0x800000)', 'SUBALIGN(8)']
    overlay_base = 'SECTIONS { . = 0x400000; .text : { *(.text) } /DISCARD/ : { *(.data .bss .probe) } '
    for n in range(4):
        for sequence in itertools.product(overlay_atoms, repeat=n):
            options = ' '.join(sequence)
            yield 'overlay-header-' + str(n) + '-' + '-'.join(str(overlay_atoms.index(t)) for t in sequence), overlay_base + 'OVERLAY 0x500000 : ' + options + ' { .one { *(.ov1) } .two { *(.ov2) } } marker = .; }', ['.one', '.two']
    for n in range(4):
        for sequence in itertools.product(['AT>rom', ':text', '=0x90'], repeat=n):
            tail = ' '.join(sequence)
            yield 'overlay-trailer-' + str(n) + '-' + tail, prefix + memory + 'SECTIONS { .text : { *(.text) } >ram :text /DISCARD/ : { *(.data .bss .probe .ov2) } OVERLAY 0x500000 : { .one { *(.ov1) } } >ram ' + tail + ' }', ['.one']
    for tail in ['', ':text', '=0x90', ':text =0x90', '=0x90 :text', '=0x90 =0x91', ':text :text']:
        yield 'overlay-member-' + tail, prefix + 'SECTIONS { . = 0x400000; .text : { *(.text) } :text /DISCARD/ : { *(.data .bss .probe .ov2) } OVERLAY 0x500000 : { .one { *(.ov1) } ' + tail + ' } }', ['.one']
    for body in [';', '; .one { BYTE(1) }', '.one { BYTE(1) };', '.one { BYTE(1) },']:
        yield 'overlay-boundary-' + body, base + 'OVERLAY 0x500000 : { ' + body + ' } }', ['.one']
    for tail in [',', ';', '>ram,', '>ram ;']:
        yield 'overlay-end-' + tail, prefix + memory + 'SECTIONS { .text : { *(.text) } >ram :text /DISCARD/ : { *(.data .bss .probe .ov2) } OVERLAY 0x500000 : { .one { *(.ov1) } } ' + tail + ' marker = .; }', ['.one']
    for address in ['0x500000', '0x800000']:
        for at in ['', 'AT(0x900000)']:
            yield 'empty-' + address + at, overlay_base + 'OVERLAY ' + address + ' : ' + at + ' {} marker = .; .after ALIGN(0x1000) : { BYTE(0x42) } }', ['.after']
    lists = ['', ',', ',,', ',.missing', ', .missing', '.text,.missing', '.text, .missing', '.text , .missing',
             '.text ,, .missing', '.text , , .missing', '.text ,', '.text,,.missing', '".text," .missing', '"" .missing']
    for command in ['NOCROSSREFS', 'NOCROSSREFS_TO']:
        for names in lists:
            yield command + '-' + names, command + '(' + names + ') ' + base + '.probe : { *(.probe) } }', ['.probe']


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path)
    ap.add_argument('--parser', type=Path)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--source', required=True)
    ap.add_argument('--bits', type=int, nargs='+', default=[64])
    ap.add_argument('--routes', nargs='+', default=['direct'])
    ap.add_argument('--retained', action='store_true')
    ap.add_argument('--partial', action='store_true')
    a = ap.parse_args()
    assert (a.bald is None) != (a.parser is None)
    rows = []
    assembly = '.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n.section .probe,"a"\n.byte 0x55\n.section .ov1,"a"\n.byte 1,2,3\n.section .ov2,"a"\n.byte 4,5\n'
    with tempfile.TemporaryDirectory(prefix='bald-section-grammar-') as directory:
        work = Path(directory)
        def run(argv, cache='off'):
            argv = list(map(str, argv))
            r = subprocess.run(argv, cwd=work, capture_output=True, timeout=60, env={**os.environ, 'BALD_CACHE': cache})
            return dict(command=argv, status=r.returncode, stdout=r.stdout.decode(errors='backslashreplace'), stderr=r.stderr.decode(errors='backslashreplace'))
        tools = {'gnu': Path('/usr/bin/ld'), 'lld': a.lld.absolute()}
        links = {}
        if a.bald:
            for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
                links[mode] = work / name
                links[mode].symlink_to(a.bald.resolve())
        cases = list(scripts())
        for bits in a.bits:
            source = assembly if bits == 64 else assembly.replace('mov $60,%eax; mov $7,%edi; syscall', 'mov $1,%eax; mov $7,%ebx; int $0x80')
            (work / 'entry.s').write_text(source)
            built = run(['clang', '-m' + str(bits), '-c', 'entry.s', '-o', 'entry.o']); assert built['status'] == 0, built
            for mode, reference in tools.items():
                for route in a.routes:
                    for name, script, selected in cases:
                        (work / 'fragment.ld').write_text(script)
                        (work / 'layout.ld').write_text('INCLUDE fragment.ld\n' if route == 'include' else script)
                        opts = ['-m', 'elf_x86_64' if bits == 64 else 'elf_i386'] + (['-r'] if a.partial else [])
                        opts += ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                        opts += ['entry.o', '-o', 'reference']
                        (work / 'reference').unlink(missing_ok=True)
                        ref = run([reference, *opts]); valid = ref['status'] == 0
                        row = dict(case=name, mode=mode, route=route, bits=bits, partial=a.partial, script=script, assembly=source, reference=ref)
                        assert (work / 'reference').exists() == valid, row
                        if a.parser:
                            result = subprocess.run([a.parser], input=mode + '\t' + script.encode().hex() + '\n', text=True, capture_output=True, timeout=10)
                            row['candidate'] = dict(status=0 if result.stdout.startswith('OK') else 1, diagnostic=result.stdout)
                        else:
                            opts[-1] = 'candidate'
                            (work / 'candidate').unlink(missing_ok=True)
                            candidate = run([links[mode], *opts]); row['candidate'] = candidate
                            assert (work / 'candidate').exists() == (candidate['status'] == 0), row
                            if candidate['status'] == 0 and valid:
                                row['reference_facts'], row['candidate_facts'] = facts(work/'reference'), facts(work/'candidate')
                                for section in selected:
                                    if section in row['reference_facts']['sections']:
                                        want, got = (row[k]['sections'].get(section) for k in ['reference_facts','candidate_facts'])
                                        for key in ['type', 'flags', 'address', 'size', 'align', 'bytes']:
                                            assert want[key] == got[key], (row,section,key)
                                if name.startswith('empty-'):
                                    assert row['reference_facts']['symbols']['marker']['value'] == row['candidate_facts']['symbols']['marker']['value'], row
                                if bits == 64 and not a.partial:
                                    row['reference_native'] = run([work/'reference']); row['candidate_native'] = run([work/'candidate'])
                                    assert row['reference_native']['status'] == row['candidate_native']['status'] == 7, row
                        if a.bald and a.retained:
                            fresh = (work/'candidate').read_bytes() if (work/'candidate').exists() else None
                            row['retained'] = run([links[mode], '--incremental', *opts], str(work/'cache'))
                            assert (row['retained']['status'] == 0) == valid, row
                            if valid:
                                assert fresh == (work/'candidate').read_bytes(), row
                                row['fresh_retained_identical'] = True
                            else:
                                assert not (work/'candidate').exists(), row
                        row['matches'] = valid == (row['candidate']['status'] == 0)
                        rows.append(row)
        report = dict(source=a.source, candidate_sha256=digest(a.bald or a.parser), references={mode:dict(path=str(p),sha256=digest(p)) for mode,p in tools.items()}, cases=len(rows), discrepancies=sum(not r['matches'] for r in rows), rows=rows)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    content=(json.dumps(report,indent=2)+'\n').encode()
    if a.output.suffix=='.gz':
        with gzip.GzipFile(filename=str(a.output),mode='wb',mtime=0) as f:f.write(content)
    else:a.output.write_bytes(content)
    print({k:report[k] for k in ['cases','discrepancies']})
    assert report['discrepancies']==0


if __name__=='__main__':main()
