#!/usr/bin/env python3
"""Prepare native 128-region/alias fixtures for matched linker performance gates."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


def facts(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    strings = data[headers[names][4]:headers[names][4] + headers[names][5]]
    return {strings[h[0]:].split(b'\0', 1)[0].decode(): dict(address=h[3], size=h[5], flags=h[2])
            for h in headers if strings[h[0]:].startswith(b'.part')}


def fixture(shape, symbols, success_exit=23):
    """Return assembly/script; extra f0..fN remain in the entry region."""
    assert shape in ['dense128', 'alias-repeated128', 'alias-distinct128']
    assert symbols >= 0 and 0 <= success_exit < 256
    assembly = '.section .in0,"ax",@progbits\n.global _start\n_start:\n'
    for index in range(1, 128):
        assembly += f' cmpb ${index}, value_{index}(%rip)\n jne .Lbad\n'
    assembly += f' mov ${success_exit},%edi\n jmp .Lexit\n.Lbad: mov ${(success_exit + 1) % 256},%edi\n.Lexit: mov $60,%eax\n syscall\n'
    for index in range(symbols):
        assembly += f'.global f{index}\n.type f{index},@function\nf{index}: ret\n.size f{index}, .-f{index}\n'
    for index in range(1, 128):
        assembly += f'.section .in{index},"a",@progbits\n.global value_{index}\nvalue_{index}: .byte {index}\n'
    assembly += '.section .note.GNU-stack,"",@progbits\n'
    script = 'ENTRY(_start)\nMEMORY {\n'
    if shape == 'dense128':
        for index in range(128):
            script += f' r{index} : ORIGIN = {0x400000 + index * 0x10000}, LENGTH = 65536\n'
        script += '}\n'
    else:
        script += ' ram : ORIGIN = 0x400000, LENGTH = 0x200000\n}\n'
        aliases = 1 if shape == 'alias-repeated128' else 128
        for index in range(aliases):
            script += f'REGION_ALIAS("alias{index}", ram)\n'
    script += 'SECTIONS {\n'
    for index in range(128):
        region = f'r{index}' if shape == 'dense128' else ('alias0' if shape == 'alias-repeated128' else f'alias{index}')
        script += f' .part{index} : ALIGN(4096) {{ *(.in{index}) }} >{region}\n'
    script += ' /DISCARD/ : { *(.text .data .bss .note.GNU-stack) }\n}\n'
    return assembly, script


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--symbols', type=int, default=0)
    parser.add_argument('--success-exit', type=int, default=7)
    args = parser.parse_args()
    work = args.out.resolve()
    work.mkdir(parents=True, exist_ok=True)
    rows = []
    for shape in ['dense128', 'alias-repeated128', 'alias-distinct128']:
        directory = work / shape
        directory.mkdir(exist_ok=True)
        assembly, script = fixture(shape, args.symbols, args.success_exit)
        (directory / 'input.s').write_text(assembly)
        (directory / 'layout.ld').write_text(script)
        compile_command = ['as', 'input.s', '-o', 'input.o']
        subprocess.run(compile_command, cwd=directory, check=True)
        row = dict(shape=shape, directory=str(directory), assembly_sha256=hashlib.sha256(assembly.encode()).hexdigest(),
                   script_sha256=hashlib.sha256(script.encode()).hexdigest(),
                   object_sha256=hashlib.sha256((directory / 'input.o').read_bytes()).hexdigest(),
                   args=['-T', 'layout.ld', 'input.o'], compile_command=compile_command)
        if args.reference:
            command = [str(args.reference.resolve()), '-T', 'layout.ld', 'input.o', '-o', 'reference.out']
            result = subprocess.run(command, cwd=directory, capture_output=True)
            row['reference'] = dict(command=command, status=result.returncode, stderr=result.stderr.decode(errors='replace'))
            assert result.returncode == 0, row
            output = directory / 'reference.out'
            execution = subprocess.run([str(output)], cwd=directory)
            assert execution.returncode == args.success_exit, (shape, execution.returncode)
            row['reference'].update(native_exit=execution.returncode, sections=facts(output))
            assert len(row['reference']['sections']) == 128
            for index in range(128):
                code_end = 0x400000 + row['reference']['sections']['.part0']['size']
                expected = (0x400000 + index * 0x10000 if shape == 'dense128' else
                            0x400000 if index == 0 else ((code_end + 4095) & -4096) + (index - 1) * 4096)
                assert row['reference']['sections'][f'.part{index}']['address'] == expected, row
        rows.append(row)
    (work / 'manifest.json').write_text(json.dumps(rows, indent=2) + '\n')
    print(json.dumps(dict(fixtures=len(rows), reference_native_executions=sum(r.get('reference', {}).get('native_exit') == args.success_exit for r in rows))))


if __name__ == '__main__':
    main()
