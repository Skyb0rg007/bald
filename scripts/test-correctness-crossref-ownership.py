#!/usr/bin/env python3
"""F324: reference/fresh/retained ownership edits, including address-range traps."""
import argparse
import importlib.util
import struct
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
    ap.add_argument('--elf32', action='store_true', help='decode IA32 outputs without native execution')
    ap.add_argument('--relocatable', action='store_true', help='exercise partial links')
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
    if args.elf32:
        assembly = b'.text\n.globl _start\n_start: mov target, %ebx\nmov $1, %eax\nint $0x80\n.data\n.globl obj\nobj: .long 7\n'
    definitions = [
        'target = obj;', 'target = ADDR(.data);', 'target = .;',
        'PROVIDE(target = obj);', 'HIDDEN(target = .);',
        'PROVIDE_HIDDEN(target = obj);',
        'target = ABSOLUTE(obj);', 'target = ABSOLUTE(.);',
        'alias = obj; target = alias;', 'target = obj + 0;',
        # Relative provenance remains .data even outside that section; the
        # absolute value inside .data remains unrestricted.
        'target = obj + 0x1000;', 'target = ABSOLUTE(ADDR(.data));',
        'target = . + 0;', 'target = 0 + .;', 'target = ALIGN(., 1);',
        'target = 1 ? . : obj;', 'target = 0 ? . : obj;',
        'dot_alias = .; target = dot_alias;',
    ]
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include', 'positional']:
            for rule_index, rule in enumerate([
                'NOCROSSREFS(.text .data)', 'NOCROSSREFS_TO(.data .text)',
                'NOCROSSREFS_TO(.text .data)', '',
            ]):
                directory = gate.directory(f'{mode}-{route}-{rule_index}', assembly)
                if args.elf32:
                    gate_module.checked([gate.assembler, '-m32', '-c', directory / 'input.s', '-o', directory / 'input.o'])
                for edit, definition in enumerate(definitions):
                    text = (f'{rule}\nENTRY(_start) SECTIONS {{ . = 0x400000; '
                            '.text : { *(.text) } .data ALIGN(0x1000) : { '
                            f'{definition} *(.data) }} }}\n')
                    script = directory / 'script.ld'
                    script.write_text(text)
                    flags = ['-T', script]
                    if route == 'positional':
                        # Keep layout explicit: GNU augments default sections
                        # for positional output descriptions (a separate policy).
                        script.write_text(text.replace(rule, '', 1))
                        positional = directory / 'restriction.ld'
                        positional.write_text((rule or 'NOCROSSREFS()') + '\n')
                        flags = ['-T', script, positional]
                    if route == 'include':
                        wrapper = directory / 'include.ld'
                        wrapper.write_text(f'INCLUDE {script}\n')
                        flags = ['-T', wrapper]
                    def inspect(image):
                        return metadata(image)
                    # Address-outside-owner controls test enforcement only.
                    execute = None if args.elf32 or args.relocatable or '+ 0x1000' in definition else native
                    if args.elf32:
                        flags = ['-m', 'elf_i386', *flags]
                    if args.relocatable:
                        flags = ['-r', *flags]
                    gate.link('crossref-ownership', mode, directory, edit,
                              flags, inspect, execute)
    audit_allocations(gate, args)
    if not args.relocatable:
        audit_default_bounds(gate, args)
    else:
        audit_tentative_alias(gate, args)
    gate.finish()


def audit_allocations(gate, args):
    """COMMON allocations and generated boundaries, with exact override controls."""
    code = (b'.text\n.globl _start\n_start: mov $7,%ebx\nmov $1,%eax\nint $0x80\n'
            if args.elf32 else b'.text\n.globl _start\n_start: mov $7,%edi\nmov $60,%eax\nsyscall\n')
    pointer = b'.long ' if args.elf32 else b'.quad '
    cases = [('common', b'target', b'.comm target,4,4\n', '.bss', '*(COMMON)', '')]
    for marker in ['__start_data', '__stop_data']:
        for label, override, data in [
            ('generated', '', b'.section data,"aw"\n.long 7\n'),
            ('script-absolute', f'{marker} = ABSOLUTE(ADDR(data));', b'.section data,"aw"\n.long 7\n'),
            ('object', '', f'.section data,"aw"\n.globl {marker}\n{marker}: .long 7\n'.encode()),
        ]:
            cases.append((marker + '-' + label, marker.encode(), data, 'data', '*(data)', override))
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include', 'positional']:
            for name, symbol, body, section, inputs, override in cases:
                directory = gate.directory(f'allocation-{mode}-{route}-{name}', code + pointer + symbol + b'\n' + body)
                if args.elf32:
                    gate_module.checked([gate.assembler, '-m32', '-c', directory / 'input.s', '-o', directory / 'input.o'])
                for edit, rule in enumerate(['', f'NOCROSSREFS(.text {section})',
                        f'NOCROSSREFS_TO({section} .text)', f'NOCROSSREFS_TO(.text {section})', '']):
                    script = directory / 'script.ld'
                    script.write_text(f'{rule}\nENTRY(_start) SECTIONS {{ .text 0x400000 : {{ *(.text) }} '
                                      f'{section} ALIGN(0x1000) : {{ {inputs} }} {override} }}\n')
                    flags = ['-T', script]
                    if route == 'positional':
                        script.write_text(script.read_text().replace(rule, '', 1))
                        positional = directory / 'restriction.ld'
                        positional.write_text((rule or 'NOCROSSREFS()') + '\n')
                        flags = ['-T', script, positional]
                    if route == 'include':
                        wrapper = directory / 'include.ld'
                        wrapper.write_text(f'INCLUDE {script}\n')
                        flags = ['-T', wrapper]
                    if args.elf32:
                        flags = ['-m', 'elf_i386', *flags]
                    if args.relocatable:
                        flags = ['-r', *flags]
                    gate.link('allocation-ownership', mode, directory, edit, flags,
                              metadata, None if args.elf32 or args.relocatable else native)


def audit_tentative_alias(gate, args):
    # GNU rejects any unallocated COMMON --defsym expression, independently
    # of restrictions. LLD supports it and keeps the alias SHN_COMMON.
    pointer = b'.long ' if args.elf32 else b'.quad '
    assembly = b'.text\n.globl _start\n_start: ' + pointer + b'target\n.comm common,4,4\n'
    directory = gate.directory('tentative-lld-alias', assembly)
    if args.elf32:
        gate_module.checked([gate.assembler, '-m32', '-c', directory / 'input.s', '-o', directory / 'input.o'])
    for edit, rule in enumerate(['', 'NOCROSSREFS(.text .bss)',
            'NOCROSSREFS_TO(.bss .text)', 'NOCROSSREFS_TO(.text .bss)', '']):
        script = directory / 'script.ld'
        script.write_text(rule + ' SECTIONS { .text : { *(.text) } .bss : { *(COMMON) } }')
        flags = ['-r', '--defsym=target=common', '-T', script]
        if args.elf32:
            flags = ['-m', 'elf_i386', *flags]
        gate.link('tentative-alias-ownership', 'lld', directory, edit, flags, metadata)


def audit_default_bounds(gate, args):
    # These names are default-script/generated symbols. Positional restrictions
    # retain each frontend's own default layout; only named ownership is compared.
    code = (b'.text\n.globl _start\n_start: mov $7,%ebx\nmov $1,%eax\nint $0x80\n'
            if args.elf32 else b'.text\n.globl _start\n_start: mov $7,%edi\nmov $60,%eax\nsyscall\n')
    pointer = b'.long ' if args.elf32 else b'.quad '
    for mode in ['gnu', 'lld']:
        for marker in ['_end', '__bss_start']:
            directory = gate.directory(f'bounds-{mode}-{marker}', code + pointer + marker.encode() + b'\n.bss\n.long 0\n')
            if args.elf32:
                gate_module.checked([gate.assembler, '-m32', '-c', directory / 'input.s', '-o', directory / 'input.o'])
            for edit, (rule, override) in enumerate([
                ('', ''), ('NOCROSSREFS(.text .bss)', ''),
                ('NOCROSSREFS_TO(.bss .text)', ''),
                ('NOCROSSREFS(.text .bss)', f'{marker} = ABSOLUTE(0x1234);'),
                ('NOCROSSREFS_TO(.text .bss)', ''), ('', ''),
            ]):
                if mode == 'gnu' and override:
                    continue
                script = directory / 'bounds.ld'
                script.write_text(f'{rule}\n{override}\n')
                flags = [script]
                if args.elf32:
                    flags = ['-m', 'elf_i386', *flags]
                # The dead relocation's target is decoded as a symbol owner;
                # default image addresses intentionally differ among linkers.
                gate.link('default-bound-ownership', mode, directory, edit, flags,
                          lambda image: symbol_owner(image, marker.encode()),
                          None if args.elf32 else native)


def symbol_owner(image, wanted):
    data = image.read_bytes()
    wide = data[4] == 2
    off = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', data, off + i * size) for i in range(count)]
    strings = headers[names]
    names = data[strings[4]:strings[4] + strings[5]]
    for h in headers:
        if h[1] != 2:
            continue
        strings = headers[h[6]]
        table = data[strings[4]:strings[4] + strings[5]]
        for at in range(h[4], h[4] + h[5], h[9]):
            fields = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', data, at)
            if table[fields[0]:].split(b'\0', 1)[0] == wanted:
                index = fields[3] if wide else fields[5]
                return 'ABS' if index == 0xfff1 else names[headers[index][0]:].split(b'\0', 1)[0].decode()
    raise AssertionError((image, wanted, 'missing symbol'))


def metadata(image):
    data = image.read_bytes()
    wide = data[4] == 2
    off = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', data, off + i * size) for i in range(count)]
    strings = headers[names]
    names = data[strings[4]:strings[4] + strings[5]]
    payload = {}
    values = {}
    for h in headers:
        name = names[h[0]:].split(b'\0', 1)[0]
        if name in [b'.text', b'.data']:
            payload[name.decode()] = data[h[4]:h[4] + h[5]].hex()
        if h[1] == 2:
            strings = headers[h[6]]
            table = data[strings[4]:strings[4] + strings[5]]
            for at in range(h[4], h[4] + h[5], h[9]):
                fields = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', data, at)
                sym = table[fields[0]:].split(b'\0', 1)[0]
                if sym in [b'obj', b'target']:
                    values[sym.decode()] = fields[4] if wide else fields[1]
    return dict(payload=payload, values=values)


def native(image):
    result = gate_module.run([image])
    assert result.returncode == 7, (image, result.returncode, result.stderr)


if __name__ == '__main__':
    main()
