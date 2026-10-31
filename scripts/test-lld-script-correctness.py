#!/usr/bin/env python3
"""Compare script header, TLS and file placement against a reference LLD.

Usage: test-lld-script-correctness.py BALD REFERENCE_LLD
"""
import pathlib
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.check_output(args, text=True)


with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    asm = root / 'input.s'
    obj = root / 'input.o'
    asm.write_text('''.globl _start
.text
_start: mov v(%rip), %edi
mov $60, %eax
syscall
.section .rodata,"a"
.quad 3
.section .tdata,"awT",@progbits
.long 5
.section .tbss,"awT",@nobits
.zero 4
.data
.p2align 4
v: .long 42
''')
    run('as', str(asm), '-o', str(obj))
    cases = {
        'unused': 'PHDRS { a PT_LOAD FILEHDR PHDRS; b PT_LOAD; c PT_LOAD; } SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } :a } x = SIZEOF_HEADERS;',
        'none': 'PHDRS { a PT_LOAD FILEHDR PHDRS; } SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } :a .rodata : { *(.rodata) } :NONE .data : { *(.data) } :a }',
        'shared': 'PHDRS { a PT_LOAD FILEHDR PHDRS; b PT_LOAD; } SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } :a :b .rodata : { *(.rodata) } :a .data : { *(.data) } :b }',
        'tbss': 'PHDRS { a PT_LOAD FILEHDR PHDRS; b PT_LOAD; tls PT_TLS; } SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } :a .tdata : { *(.tdata) } :a :tls . = ALIGN(0x1000) + 4; .tbss : { *(.tbss) } :b :tls .data : { *(.data) } :b }',
        'loadaddr': 'SECTIONS { . = 0x400000; .text : { *(.text) } . = 0x800000; .data : { *(.data) } .tdata : AT(0x500000) { *(.tdata) } .tbss : { *(.tbss) } x = LOADADDR(.tbss); }',
        'headers': 'SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } } x = SIZEOF_HEADERS;',
    }
    for name, text in cases.items():
        script = root / 'script.ld'
        script.write_text(text)
        if name == 'headers':
            asm.write_text('.globl _start\n.text\n_start: ret\n.data\n.long 1\n')
            run('as', str(asm), '-o', str(obj))
        for options in ([[], ['--no-rosegment'], ['-z', 'nognustack']] if name == 'headers' else [[]]):
            symbols = []
            offsets = []
            for index, linker in enumerate(sys.argv[1:]):
                output = root / f'out{index}'
                run(linker, *options, '-T', str(script), str(obj), '-o', str(output))
                symbols.append([line.split()[1] for line in run('readelf', '-sW', str(output)).splitlines() if line.split()[-1:] == ['x']])
                if name in ('none', 'shared', 'tbss'):
                    assert subprocess.run([str(output)]).returncode == 42, name
                offsets.append([line.split()[4:6] for line in run('objdump', '-h', str(output)).splitlines() if line.split()[1:2] in [['.text'], ['.rodata'], ['.data'], ['.tbss']]])
            assert symbols[0] == symbols[1], (name, options, symbols)
            if name in ('none', 'shared', 'tbss'):
                assert offsets[0] == offsets[1], (name, offsets)
            print(name, options, 'passed')
    asm.write_text('.syntax unified\n.section .text.code,"axy",%progbits\n.globl _start\n_start: bx lr\n.section .rodata,"a"\n.long 5\n.data\n.long 1\n')
    run('llvm-mc', '-triple=armv7a-none-eabi', '-filetype=obj', str(asm), '-o', str(obj))
    for option in ('--xosegment', '--no-xosegment'):
      for kind in ([], ['-pie'], ['-shared']):
          permissions = []
          for index, linker in enumerate(sys.argv[1:]):
              output = root / f'arm{index}'
              run(linker, *kind, '--no-rosegment', option, str(obj), '-o', str(output))
              permissions.append(sorted(set(''.join(line.split()[6:-1]) for line in run('readelf', '-lW', str(output)).splitlines() if line.strip().startswith('LOAD '))))
          assert permissions[0] == permissions[1], (option, permissions)
          print('ARM', option, 'passed')
