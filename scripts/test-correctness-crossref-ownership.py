#!/usr/bin/env python3
"""F324: reference/fresh/retained ownership edits, including address-range traps."""
import argparse
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location('byte_gate', Path(__file__).with_name('test-correctness-version-byte-repairs.py'))
gate_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate_module)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--lld', type=Path)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--build-source', required=True)
    ap.add_argument('--keep-going', action='store_true')
    args = ap.parse_args()
    gate = gate_module.Gate(args)
    assembly = b'''.text
.globl _start
_start: mov target(%rip), %edi
mov $60, %eax
syscall
.data
.globl obj
obj: .long 7
'''
    definitions = [
        'target = obj;', 'target = ADDR(.data);', 'target = .;',
        'PROVIDE(target = obj);', 'HIDDEN(target = .);',
        'PROVIDE_HIDDEN(target = obj);',
        'target = ABSOLUTE(obj);', 'target = ABSOLUTE(.);',
        'alias = obj; target = alias;', 'target = obj + 0;',
        # Relative provenance remains .data even outside that section; the
        # absolute value inside .data remains unrestricted.
        'target = obj + 0x1000;', 'target = ABSOLUTE(ADDR(.data));',
    ]
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include', 'positional']:
            for rule_index, rule in enumerate([
                'NOCROSSREFS(.text .data)', 'NOCROSSREFS_TO(.data .text)',
                'NOCROSSREFS_TO(.text .data)', '',
            ]):
                directory = gate.directory(f'{mode}-{route}-{rule_index}', assembly)
                for edit, definition in enumerate(definitions):
                    text = (f'{rule}\nENTRY(_start) SECTIONS {{ . = 0x400000; '
                            '.text : { *(.text) } .data ALIGN(0x1000) : { '
                            f'{definition} *(.data) }} }}\n')
                    script = directory / 'script.ld'
                    script.write_text(text)
                    flags = [script] if route == 'positional' else ['-T', script]
                    if route == 'include':
                        wrapper = directory / 'include.ld'
                        wrapper.write_text(f'INCLUDE {script}\n')
                        flags = ['-T', wrapper]
                    def inspect(image):
                        sections = gate_module.sections(image)
                        syms = gate_module.symbols(image)
                        return dict(payload={k.decode(): sections[k].hex() for k in [b'.text', b'.data']},
                                    values={k.decode(): syms[k] for k in [b'obj', b'target']})
                    # Address-outside-owner controls test enforcement only.
                    execute = None if '+ 0x1000' in definition else native
                    gate.link('crossref-ownership', mode, directory, edit,
                              flags, inspect, execute)
    gate.finish()


def native(image):
    result = gate_module.run([image])
    assert result.returncode == 7, (image, result.returncode, result.stderr)


if __name__ == '__main__':
    main()
