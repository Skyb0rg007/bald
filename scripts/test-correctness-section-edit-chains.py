#!/usr/bin/env python3
"""Section/OVERLAY grammar edits through an existing output and retained cache."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
from correctness_section_support import digest, facts, tool_records, valid_loads, execute_consumer, write_report


def scenarios(mode, route):
    prefix = 'ENTRY(_start) '
    body = '.text 0x400000 : { *(.text) } .target 0x402000 : { *(.target) } '
    ordinary = prefix + 'SECTIONS { ' + body
    yield 'header', [ordinary + '.probe 0x500000 ' + h + ' : { *(.probe) } /DISCARD/ : { *(.ov1 .ov2) } }' for h in ['', '(NOLOAD) (NOLOAD)', '(NOLOAD)', '']], ['.probe']
    p = prefix + 'PHDRS { text PT_LOAD FLAGS(5); } MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x200000 rom : ORIGIN = 0x800000, LENGTH = 0x200000 } SECTIONS { .text : { *(.text) } >ram :text .target 0x402000 : { *(.target) } >ram :text .probe 0x500000 : { *(.probe) } '
    tails = ['>ram AT>rom :text =0x90', '>ram >ram', '>ram :text =0x91', '>ram AT>rom :text =0x90']
    if route == 'positional':
        # GNU's default script has no MEMORY selectors; its augmenting script
        # control uses PHDR/fill ordering, while -T/INCLUDE exercise both regions.
        p = prefix + 'PHDRS { text PT_LOAD FLAGS(5); } SECTIONS { .text 0x400000 : { *(.text) } :text .target 0x402000 : { *(.target) } :text .probe 0x500000 : { *(.probe) } '
        tails = [':text =0x90', '=0x90 =0x91', ':text =0x91', ':text =0x90']
    yield 'trailer', [p + t + ' /DISCARD/ : { *(.ov1 .ov2 .data .bss) } }' for t in tails], ['.probe']
    p = ordinary + 'OVERLAY 0x600000 : '
    tail = ' { .one { *(.ov1) } .two { *(.ov2) } } /DISCARD/ : { *(.probe) } }'
    yield 'overlay-header', [p + h + tail for h in ['AT(0x800000)', 'AT(0x800000) AT(0x900000)', 'AT(0x900000)', 'AT(0x800000)']], ['.one', '.two']
    member_valid = ':text =0x90' if mode == 'gnu' else ':text'
    p = prefix + 'PHDRS { text PT_LOAD FLAGS(5); } SECTIONS { .text 0x400000 : { *(.text) } :text .target 0x402000 : { *(.target) } :text OVERLAY 0x600000 : AT(0x800000) { .one { *(.ov1) } '
    yield 'overlay-boundary', [p + t + ' } /DISCARD/ : { *(.probe .ov2) } }' for t in [member_valid, ';', ':text :text', member_valid]], ['.one']
    p = ordinary + '. = 0x403000; OVERLAY '
    yield 'empty-overlay', [p + s for s in ['0x600000 : AT(0x800000) {} marker = .; /DISCARD/ : { *(.probe .ov1 .ov2) } }', '0x600000 : AT(0x800000) { ; } marker = .; /DISCARD/ : { *(.probe .ov1 .ov2) } }', '0x700000 : AT(0x900000) {} marker = .; /DISCARD/ : { *(.probe .ov1 .ov2) } }', '0x600000 : AT(0x800000) {} marker = .; /DISCARD/ : { *(.probe .ov1 .ov2) } }']], []
    p = ordinary + '.probe 0x500000 : { *(.probe) } /DISCARD/ : { *(.ov1 .ov2) } }'
    yield 'nocross-tokens', [r + p for r in ['NOCROSSREFS(.missing .target) ', 'NOCROSSREFS(.text .target) ', 'NOCROSSREFS_TO(.text .target) ', 'NOCROSSREFS(.missing .target) ']], ['.target']
    p = ordinary + 'OVERLAY 0x600000 : '
    tail = ' { .one.a { *(.ov1) } .onea { *(.ov2) } } /DISCARD/ : { *(.probe) } '
    expected = '0x800003' if mode == 'gnu' else '0'
    initial = p + 'AT(0x800000)' + tail + ' expected = ' + expected + '; }'
    invalid = p + 'AT(0x800000) AT(0x900000)' + tail + ' expected = 0; }'
    changed = p + 'AT(0x800000)' + tail + ' PROVIDE(__load_start_onea = 0x1234); expected = 0x1234; }'
    yield 'overlay-symbols', [initial, invalid, changed, initial], ['.one.a', '.onea']


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--qemu-i386', type=Path)
    ap.add_argument('--source', required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--bits', nargs='+', type=int, default=[32, 64])
    ap.add_argument('--routes', nargs='+', default=['direct', 'include', 'positional'])
    a = ap.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-section-edit-') as directory:
        work = Path(directory)
        refs = {'gnu': Path('/usr/bin/ld'), 'lld': a.lld.absolute()}
        links = {}
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            links[mode] = work/name
            links[mode].symlink_to(a.bald.resolve())
        def run(argv, cache='off'):
            argv = list(map(str, argv))
            result = subprocess.run(argv, cwd=work, capture_output=True, timeout=60,
                                    env={**os.environ, 'BALD_CACHE': cache})
            return dict(command=argv, status=result.returncode,
                        stdout=result.stdout.decode(errors='backslashreplace'),
                        stderr=result.stderr.decode(errors='backslashreplace'))
        for bits in a.bits:
            exit_code = 'mov $60,%eax; mov $7,%edi; syscall' if bits == 64 else 'mov $1,%eax;mov $7,%ebx;int $0x80'
            assembly = '.globl _start\n.text\n_start:call target;'+exit_code+'\n.section .target,"ax"\n.globl target\ntarget:ret\n.section .probe,"aw"\n.byte 0x55\n.section .ov1,"a"\n.byte 1,2,3\n.section .ov2,"a"\n.byte 4,5\n'
            (work/'entry.s').write_text(assembly)
            built = run(['clang', '-m'+str(bits), '-c', 'entry.s', '-o', 'entry.o'])
            assert built['status'] == 0, built
            for mode, ref in refs.items():
                for route in a.routes:
                    for scenario, scripts, selected in scenarios(mode, route):
                        scenario_assembly = assembly
                        if scenario == 'overlay-symbols':
                            register, result_register = ('%rax', '%edi') if bits == 64 else ('%eax', '%ebx')
                            consume = ('mov $__load_start_onea,'+register+';cmp $expected,'+register+
                                       ';jne failed;mov $7,'+result_register+';jmp finish;failed:mov $99,'+
                                       result_register+';finish:'+('mov $60,%eax;syscall' if bits == 64 else 'mov $1,%eax;int $0x80'))
                            scenario_assembly = assembly.replace(exit_code, consume).replace('.globl _start', '.weak __load_start_onea\n.globl _start')
                        (work/'entry.s').write_text(scenario_assembly)
                        built = run(['clang', '-m'+str(bits), '-c', 'entry.s', '-o', 'entry.o'])
                        assert built['status'] == 0, built
                        cached = work/'retained'
                        cached.unlink(missing_ok=True)
                        cache = str(work/('cache-'+str(bits)+'-'+mode+'-'+route+'-'+scenario))
                        first = None
                        for step, script in enumerate(scripts):
                            (work/'fragment.ld').write_text(script)
                            (work/'layout.ld').write_text('INCLUDE fragment.ld\n' if route == 'include' else script)
                            common = ['-m', 'elf_x86_64' if bits == 64 else 'elf_i386']
                            common += ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                            common += ['entry.o', '-o']
                            row = dict(bits=bits, mode=mode, route=route, scenario=scenario, step=step,
                                       script=script, assembly=scenario_assembly)
                            previous = cached.read_bytes() if cached.exists() else None
                            valid = None
                            for label, exe in [('reference', ref), ('fresh', links[mode]), ('retained', links[mode])]:
                                out = work/label
                                if label != 'retained':
                                    out.unlink(missing_ok=True)
                                flags = [] if label == 'reference' else ['--no-fork', '--threads=1', '--incremental']
                                result = run([exe, *flags, *common, out], cache if label == 'retained' else 'off')
                                good = result['status'] == 0
                                if valid is None:
                                    valid = good
                                    assert valid == (step != 1), (row, result)
                                assert good == valid, (row, result)
                                if good:
                                    image = facts(out)
                                    valid_loads(image)
                                    result['facts'] = image
                                    result['sha256'] = digest(out)
                                    if label == 'reference':
                                        reference = image
                                    else:
                                        for section in selected:
                                            want, got = reference['sections'][section], image['sections'][section]
                                            for key in ['type', 'flags', 'address', 'size', 'align', 'bytes']:
                                                assert want[key] == got[key], (row, label, section, key)
                                        if scenario == 'empty-overlay':
                                            assert reference['symbols']['marker']['value'] == image['symbols']['marker']['value'], (row, result)
                                    result['native'] = execute_consumer(out, bits, a.qemu_i386, run)
                                    assert result['native']['status'] == 7, (row, result)
                                elif label == 'retained':
                                    assert not out.exists() or out.read_bytes() == previous, (row, result)
                                    result['publication'] = 'previous-valid-preserved' if out.exists() else 'removed'
                                    assert result['stderr'], (row, result)
                                else:
                                    assert not out.exists() and result['stderr'], (row, result)
                                row[label] = result
                            if valid:
                                assert (work/'fresh').read_bytes() == cached.read_bytes(), row
                                row['fresh_retained_identical'] = True
                                if step == 0:
                                    first = cached.read_bytes()
                                if step == 3:
                                    assert first == cached.read_bytes(), row
                                    row['restored_original_identical'] = True
                            rows.append(row)
    report = dict(source=a.source, candidate_sha256=digest(a.bald), references=tool_records(refs, a.qemu_i386),
                  steps=len(rows), failures=0, rows=rows)
    write_report(a.output, report)
    print(dict(steps=len(rows), failures=0))


if __name__ == '__main__':
    main()
