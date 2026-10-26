#!/usr/bin/env python3
"""Verify positional load placement, exact raw images, and retained/fresh edits."""
import argparse
import json
from pathlib import Path
import runpy
import os
import subprocess
import struct

support = runpy.run_path(str(Path(__file__).with_name('discover-correctness-region-phdr-placement-bytes.py')))
elf, digest = (support[k] for k in ('elf', 'digest'))
CANDIDATE = None

def run(argv, cwd, cache='off'):
    argv = list(map(str, argv))
    if CANDIDATE is not None and Path(argv[0]).resolve() == CANDIDATE:
        argv[1:1] = ['--no-fork', '--threads=1']
    p = subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE=cache))
    return dict(argv=list(map(str, argv)), status=p.returncode,
                stdout=p.stdout.decode(errors='backslashreplace'), stderr=p.stderr.decode(errors='backslashreplace'))


def section_lma(path, wanted):
    b = path.read_bytes()
    phoff, shoff = struct.unpack_from('<QQ', b, 32)
    phsize, phcount, shsize, shcount, shnames = struct.unpack_from('<HHHHH', b, 54)
    phdrs = [struct.unpack_from('<IIQQQQQQ', b, phoff+i*phsize) for i in range(phcount)]
    sections = [struct.unpack_from('<IIQQQQIIQQ', b, shoff+i*shsize) for i in range(shcount)]
    strings = sections[shnames]
    strings = b[strings[4]:strings[4]+strings[5]]
    for row in sections:
        if strings[row[0]:].split(b'\0', 1)[0] == wanted:
            load = next(h for h in phdrs if h[0] == 1 and h[3] <= row[3] < h[3]+h[6])
            return load[4]+row[3]-load[3]
    raise AssertionError((path, wanted))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--source', default='working-tree')
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    global CANDIDATE
    candidate = args.bald.resolve()
    CANDIDATE = candidate
    driver = root / 'ld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(candidate)
    assembly = b'.global _start\n.text\n_start: mov $60,%eax; mov payload(%rip),%edi; syscall\n.data\npayload: .long 7\n'
    (root / 'input.s').write_bytes(assembly)
    assembled = run(['/usr/bin/as', '--64', 'input.s', '-o', 'input.o'], root)
    assert assembled['status'] == 0, assembled
    rows = []
    for names in ('standard', 'custom'):
        text_name = b'.text' if names == 'standard' else b'.custom_text'
        data_name = b'.data' if names == 'standard' else b'.custom_data'
        for kind in ('none', 'region', 'expression'):
            script = (b'MEMORY { run (rwx) : ORIGIN = 0x400000, LENGTH = 0x20000 '
                      b'rom : ORIGIN = 0x800000, LENGTH = 0x20000 } SECTIONS { ')
            for name, pattern, address in ((text_name, b'.text', b'0x800000'),
                                            (data_name, b'.data', b'0x80000d')):
                script += name + b' : '
                if kind == 'expression':
                    script += b'AT(' + address + b') '
                script += b'{ *(' + pattern + b') } >run '
                if kind == 'region':
                    script += b'AT>rom '
            script += b'}\n'
            (root / 'body.ld').write_bytes(script)
            (root / 'outer.ld').write_bytes(b'INCLUDE body.ld\n')
            for route in ('explicit', 'explicit-include', 'positional', 'positional-include'):
                filename = 'outer.ld' if route.endswith('include') else 'body.ld'
                row = dict(names=names, kind=kind, route=route, script_hex=script.hex())
                for label, tool in (('reference', Path('/usr/bin/ld')), ('candidate', driver)):
                    output = root / (label + '.out')
                    output.unlink(missing_ok=True)
                    result = run([tool, '-e', '_start', 'input.o',
                                  *(['-T', filename] if route.startswith('explicit') else [filename]),
                                  '-o', output], root)
                    result['published'] = output.exists()
                    assert result['status'] == 0, result
                    decoded = elf(output)
                    result['elf'] = decoded
                    loads = [h for h in decoded['phdrs'] if h[0] == 1 and
                             h[3] <= decoded['entry'] < h[3] + h[6]]
                    assert len(loads) == 1, loads
                    result['entry_lma'] = loads[0][4] + decoded['entry'] - loads[0][3]
                    result['native'] = run([output], root)
                    assert result['native']['status'] == 7, result
                    row[label] = result
                row['discrepancy'] = row['reference']['entry_lma'] != row['candidate']['entry_lma']
                assert not row['discrepancy'], row
                route_args = ['-T', filename] if route.startswith('explicit') else [filename]
                raw = {}
                for label, tool in [('reference', Path('/usr/bin/ld')), ('candidate', driver)]:
                    output = root/(label+'.bin')
                    result = run([tool, '-e', '_start', 'input.o', *route_args, '--oformat=binary', '-o', output], root)
                    assert result['status'] == 0, result
                    raw[label] = output.read_bytes()
                assert raw['reference'] == raw['candidate'], (names, kind, route, 'raw-image differs', len(raw['reference']), len(raw['candidate']))
                row['raw_image_sha256'] = digest(root/'candidate.bin')
                # Keep one output/cache through a genuine script LMA edit and restoration.
                retained = root/'retained'
                for changed in [False, True, False]:
                    contents = script.replace(b'0x80000', b'0x90000') if changed else script
                    (root/'body.ld').write_bytes(contents)
                    r = run([driver, '-e', '_start', 'input.o', *route_args, '-o', retained], root, str(root/'cache'))
                    f = run([driver, '-e', '_start', 'input.o', *route_args, '-o', root/'fresh'], root)
                    assert r['status'] == f['status'] == 0, (r, f)
                    assert retained.read_bytes() == (root/'fresh').read_bytes(), (names,kind,route,changed)
                    assert run([retained], root)['status'] == 7
                rows.append(row)
    # An input not covered by the GNU default script still takes the appended
    # description's load address. This is also the correct-before/after perf
    # control when AT is absent.
    extra_asm = '.globl _start\n.text\n_start: call extra; mov %eax,%edi; mov $60,%eax; syscall\n.section .unusual,"ax"\nextra: mov $7,%eax; ret\n'
    (root/'extra.s').write_text(extra_asm)
    assert run(['as', 'extra.s', '-o', 'extra.o'], root)['status'] == 0
    for at in [False, True]:
        extra = b'SECTIONS { .extra : '+(b'AT(0x800000) ' if at else b'')+b'{ *(.unusual) } }'
        (root/'extra.ld').write_bytes(extra)
        (root/'explicit.ld').write_bytes(b'SECTIONS { . = 0x400000; .text : { *(.text) } }')
        for mixed in [False, True]:
            route = (['-T', 'explicit.ld'] if mixed else [])+['extra.ld']
            for label, tool in [('reference', Path('/usr/bin/ld')), ('candidate', driver)]:
                output = root/(label+'-extra')
                r = run([tool, 'extra.o', *route, '-o', output], root)
                assert r['status'] == 0 and run([output], root)['status'] == 7, r
                if at:
                    assert section_lma(output, b'.extra') == 0x800000, (mixed, label)
            # Native behavior and bounded load metadata, independently of ELF
            # default padding, are checked above; the retained matrix covers
            # exact Bald output stability.
    report = dict(source=args.source, assembly_hex=assembly.hex(), assembled=assembled,
                  tools={str(t): dict(sha256=digest(t), version=run([t, '--version'], root))
                         for t in (candidate, Path('/usr/bin/ld'), Path('/usr/bin/as'))}, rows=rows)
    (root / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(pairs=len(rows), discrepancies=sum(r['discrepancy'] for r in rows))))


if __name__ == '__main__':
    main()
