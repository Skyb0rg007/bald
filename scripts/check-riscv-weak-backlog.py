#!/usr/bin/env python3
"""F2185/F2192/F2207/F2208/F2209 regression matrix. Pass a bald binary."""
import pathlib
import subprocess
import sys
import tempfile

bald = str(pathlib.Path(sys.argv[1]).resolve())

def run(*args, ok=True):
    p = subprocess.run(args, text=True, capture_output=True)
    if ok:
        assert p.returncode == 0, (args, p.stderr)
    return p

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    def assemble(arch, source):
        (root / 'in.s').write_text(source)
        run('clang', '-target', arch + '-linux-gnu', '-c', str(root/'in.s'), '-o', str(root/'in.o'))
    def link(*args, ok=True):
        lld = '--linker-flavor=lld' in args
        args = [a for a in args if a != '--linker-flavor=lld']
        driver = root / ('ld.lld' if lld else 'ld')
        if not driver.exists(): driver.symlink_to(bald)
        return run(str(driver), '--no-fork', '--threads=1', '-e', '_start', str(root/'in.o'), '-o', str(root/'out'), *args, ok=ok)
    def inspect(*args):
        return run('llvm-readelf', *args, str(root/'out')).stdout
    for arch in ['riscv32', 'riscv64']:
        for small in ['', '.section .sdata,"aw"\n.word 1\n']:
            assemble(arch, '.text\n.globl _start\n_start: la gp,__global_pointer$\nret\n' + small)
            link('--linker-flavor=lld', '-pie', '-export-dynamic')
            rows = [r for r in inspect('-s').splitlines() if '__global_pointer$' in r]
            assert rows and all(' ABS ' not in r for r in rows), rows
        for section, value in [('.debug_info', '00'), ('.debug_loc', '01'), ('.debug_ranges', '01')]:
            for sub in ['dead', '_start']:
                assemble(arch, f'.text\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ndead: ret\n.section {section},""\n.reloc ., R_RISCV_SET_ULEB128, dead+3\n.reloc ., R_RISCV_SUB_ULEB128, {sub}\n.byte 0x80,0\n')
                link('--linker-flavor=lld', '--gc-sections')
                run('llvm-objcopy', '--dump-section', f'{section}={root}/field', str(root/'out'))
                assert (root/'field').read_bytes() == bytes([int(value,16) | 128, 0])
    for mode in ['-pie', '-shared']:
        for definition in ['object', 'defsym', 'script']:
            assemble('riscv64', '.text\n.globl _start\n_start: addi a0,a0,%lo(sz)\nsw a0,%lo(sz)(a1)\nret\n' + ('.globl sz\n.set sz,0x12345\n' if definition == 'object' else ''))
            (root/'script').write_text('sz = 0x12345;')
            extra = {'object': [], 'defsym': ['--defsym=sz=0x12345'], 'script': ['-T', str(root/'script')]}[definition]
            link(mode, *extra)
            run('llvm-objcopy', '--dump-section', f'.text={root}/field', str(root/'out'))
            fields = (root/'field').read_bytes()
            load = int.from_bytes(fields[:4], 'little')
            store = int.from_bytes(fields[4:8], 'little')
            assert load >> 20 == 0x345, fields.hex()
            assert ((store >> 25) << 5 | (store >> 7) & 31) == 0x345, fields.hex()
    assemble('riscv64', '.text\n.globl _start\n_start: addi a0,a0,%lo(sz)\nret\n')
    (root/'script').write_text('SECTIONS { .text : { *(.text) sz = .; } }')
    assert link('-pie', '-T', str(root/'script'), ok=False).returncode != 0
    for arch, word, relocation in [('i386', '.long', 'R_386_PC32'), ('x86_64', '.quad', 'R_X86_64_PC64')]:
        for section in ['.data', '.data.rel.ro', '.rodata', '.text']:
            for got in [False, True]:
                code = '.text\n.globl _start\n_start: ret\n.weak wk\n'
                code += f'.section {section},"' + ('aw' if section.startswith('.data') else 'ax' if section == '.text' else 'a') + f'"\n{word} wk - .\n'
                if got:
                    code += '.data\n' + ('.long wk@GOT\n' if arch == 'i386' else '.long wk@GOTPCREL\n')
                for unrelated in ["", ".globl unrelated\n.set unrelated,42\n"]:
                    assemble(arch, code + unrelated)
                    link('-pie', '--dynamic-linker=/lib/ld.so', '-z', 'notext')
                    relocs = inspect('-r')
                    dynamic = arch == 'i386' or got and section != '.text'
                    assert (relocation in relocs) == dynamic, (arch, section, got, relocs)
                    assert ('GLOB_DAT' in relocs) == (got and (arch == 'i386' or section != '.text')), relocs
    for arch, word, got in [('i386', '.long', 'wk@GOT'), ('x86_64', '.quad', 'wk@GOTPCREL')]:
        for unrelated in ['', '.globl unrelated\n.set unrelated,42\n']:
            assemble(arch, f'.text\n.globl _start\n_start: ret\n.weak wk\n{word} wk\n.data\n{word} wk-.\n.long {got}\n' + unrelated)
            link('-pie', '--dynamic-linker=/lib/ld.so', '-z', 'notext')
            assert 'wk' not in inspect('-r'), inspect('-r')
    for word in ['.long' , '.short', '.byte']:
        assemble('x86_64', f'.text\n.globl _start\n_start: ret\n.weak wk\n.section .rodata,"a"\n{word} wk - .\n')
        assert link('-pie', '--dynamic-linker=/lib/ld.so', '-z', 'notext', ok=False).returncode != 0
    print('All five backlog regression matrices passed')
