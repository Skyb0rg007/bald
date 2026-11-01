#!/usr/bin/env python3
"""Differential regressions for F2186/F2189/F2202/F2203/F2204. Usage: script BALD."""
import pathlib
import subprocess
import sys
import tempfile
from elf_facts import Elf

def run(*args):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True)
    assert result.returncode == 0, (args, result.stderr)
    return result.stdout

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    bald = pathlib.Path(sys.argv[1]).resolve()
    lld = root / 'ld.lld'
    lld.symlink_to(bald)
    def obj(name, source, arm=False):
        asm, out = root / (name + '.s'), root / (name + '.o')
        asm.write_text(source)
        if arm:
            run('clang', '--target=armv7-none-eabi', '-c', asm, '-o', out)
        else:
            run('as', asm, '-o', out)
        return out
    def link(tool, objects, script=None, flags=()):
        out = root / 'out'
        args = [tool, *flags, *objects, '-o', out]
        if script is not None:
            path = root / 'script.ld'
            path.write_text(script)
            args += ['-T', path]
        run(*args)
        return Elf(out.read_bytes())
    def probe(elf):
        return next(sym['value'] for sec in elf.sections if sec['type'] == 2
                    for sym in elf.symbols(sec) if sym['name'] == 'probe')
    a = obj('a', '.globl _start\n_start: ret\n.section .d0,"aw"\n.quad 1\n.section .d1,"aw"\n.quad 2\n.section .d2,"aw"\n.quad 3\n')
    memory = 'MEMORY { ROM : ORIGIN = 0x1000000, LENGTH = 0x10000 RAM : ORIGIN = 0x2000000, LENGTH = 0x10000 RAM2 : ORIGIN = 0x3000000, LENGTH = 0x10000 } '
    for addr in ('ALIGN(16)', '0x2000100'):
        script = memory + 'SECTIONS { .d0 : { *(.d0) } > RAM AT> ROM .e ' + addr + ' : { *(.d1) } > RAM .d2 : { *(.d2) } > RAM probe = LOADADDR(.d2); /DISCARD/ : { *(.text) } }'
        assert probe(link(bald, [a], script)) == probe(link('ld', [a], script))
    for trailer in ('', 'AT> ROM', '> RAM2 AT> ROM', '> RAM'):
        script = memory + 'SECTIONS { .d0 : { *(.d0) } > RAM AT> ROM .e : { . += 0; } ' + trailer + ' .d1 : { *(.d1) } > RAM probe = LOADADDR(.d1); /DISCARD/ : { *(.text .d2) } }'
        assert probe(link(bald, [a], script)) == probe(link('ld', [a], script)), trailer
    for flag in ('R', 'l', 'e'):
        b = obj('b', '.section .s1,"aw"\n.quad 1\n')
        c = obj('c', '.section .s1,"aw' + flag + '"\n.quad 2\n')
        for objects in ([b, c], [c, b], [b, c, b, c], [c, b, c, b]):
            for script in (None, 'SECTIONS { .s1 : { *(.s1) } }'):
                def sections(tool):
                    return [(s['flags'], s['size']) for s in link(tool, objects, script, ['-r']).sections if s['name'] == '.s1']
                expected = sections('ld') if script is None else [(3 | ({'R': 0x200000, 'l': 0x10000000, 'e': 0x80000000}[flag] if objects[0] == c else 0), 8 * len(objects))]
                assert sections(bald) == expected, (flag, script, sections(bald), expected)
    tls = obj('tls', '.globl _start\n_start: ret\n.section .tdata,"awT"\n.quad 1\n.section .tbss,"awT",@nobits\n.zero 32\n.data\n.long 2\n')
    for tbss in ('', '.tbss : { *(.tbss) } :load :tls'):
        script = 'PHDRS { load PT_LOAD AT(0xa00000); tls PT_TLS; } SECTIONS { . = 0x500000; .text : { *(.text) } :load .tdata : { *(.tdata) } :load :tls ' + tbss + ' .data : { *(.data) } :load }'
        def loads(tool):
            return [(s['paddr'], s['filesz'], s['memsz']) for s in link(tool, [tls], script).segments if s['type'] == 1]
        assert loads(bald) == loads('ld'), (tbss, loads(bald), loads('ld'))
    arm = obj('arm', '.globl _start\n.section .text.p,"axy"\n_start: bx lr\n.section .plt,"ax"\nbx lr\n.section .rodata,"a"\n.long 1\n.data\n.long 2\n', True)
    image = link(lld, [arm], flags=['--no-rosegment', '--xosegment'])
    loads = [s for s in image.segments if s['type'] == 1]
    assert sorted(s['flags'] for s in loads) == [1, 4, 5, 6], loads
    for name, permissions in [('.rodata', 4), ('.text', 1), ('.plt', 5)]:
        section = next(s for s in image.sections if s['name'] == name)
        assert any(s['flags'] == permissions and s['vaddr'] <= section['addr'] < s['vaddr'] + s['memsz'] for s in loads), (name, loads)
    library = obj('library', '.globl foo\n.type foo,%function\nfoo: bx lr\n', True)
    link(lld, [library], flags=['-shared'])
    dso = root / 'libfoo.so'
    dso.write_bytes((root / 'out').read_bytes())
    caller = obj('caller', '.globl _start\n.section .text.p,"axy"\n_start: bl foo\n.section .rodata,"a"\n.long 1\n.data\n.long 2\n', True)
    for kind in ([], ['-pie'], ['-shared']):
        image = link(lld, [caller, dso], flags=[*kind, '--no-rosegment', '--xosegment'])
        loads = [s for s in image.segments if s['type'] == 1]
        assert sorted(s['flags'] for s in loads) == [1, 4, 5, 6], loads
    print('all five load-policy regressions passed')
