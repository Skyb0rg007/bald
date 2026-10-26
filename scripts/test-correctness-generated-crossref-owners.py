#!/usr/bin/env python3
"""Reference/fresh/retained generated-owner audit; ELF32 is decoded without execution."""
import argparse
import importlib.util
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location('owners', Path(__file__).with_name('test-correctness-crossref-ownership-upstream.py'))
owners = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owners)
base = owners.gate_module


def details(image, wanted):
    data = image.read_bytes()
    wide = data[4] == 2
    off = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', data, off + i * size) for i in range(count)]
    h = headers[names]
    names = data[h[4]:h[4] + h[5]]
    sections = {names[h[0]:].split(b'\0', 1)[0].decode(): h for h in headers}
    for h in headers:
        if h[1] != 2:
            continue
        st = headers[h[6]]
        strings = data[st[4]:st[4] + st[5]]
        for at in range(h[4], h[4] + h[5], h[9]):
            f = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', data, at)
            if strings[f[0]:].split(b'\0', 1)[0] == wanted.encode():
                value, index = (f[4], f[3]) if wide else (f[1], f[5])
                owner = names[headers[index][0]:].split(b'\0', 1)[0].decode() if index < len(headers) else str(index)
                return data, wide, sections, value, owner
    raise AssertionError((image, wanted, 'missing symbol'))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', required=True, type=Path)
    ap.add_argument('--lld', type=Path)
    ap.add_argument('--out', required=True, type=Path)
    ap.add_argument('--build-source', required=True)
    ap.add_argument('--keep-going', action='store_true')
    ap.add_argument('--elf32', action='store_true')
    args = ap.parse_args()
    gate = base.Gate(args)
    pointer = '.long ' if args.elf32 else '.quad '
    code = ('.text\n.globl _start\n_start: mov $7,%ebx\nmov $1,%eax\nint $0x80\n'
            if args.elf32 else '.text\n.globl _start\n_start: mov $7,%edi\nmov $60,%eax\nsyscall\n')
    cases = []
    for family in ['init_array', 'fini_array', 'preinit_array']:
        for end in ['start', 'end']:
            marker = '__' + family + '_' + end
            cases.append((marker, '.' + family, '.text', code + pointer + marker + '\n.section .' + family + ',"aw",@' + family + '\n' + pointer + '0\n', 'array', False))
    for marker in ['__ehdr_start', '__executable_start', '__dso_handle']:
        cases.append((marker, '.text', '.data', code + '.data\n' + pointer + marker + '\n', 'header', False))
    cases.append(('_GLOBAL_OFFSET_TABLE_', '.got.plt', '.text', code + pointer + '_GLOBAL_OFFSET_TABLE_\n.section .got,"aw"\n' + pointer + '0\n.section .got.plt,"aw"\n' + pointer + '0\n', 'got', False))
    cases.append(('_TLS_MODULE_BASE_', '.tdata', '.text', code + '.long _TLS_MODULE_BASE_@dtpoff\n.section .tdata,"awT",@progbits\n' + pointer + '7\n.section .tbss,"awT",@nobits\n.skip 16\n', 'tls', False))
    shared = ('.text\n.globl probe\n.type probe,@function\nprobe: mov $7,%eax\nret\n' if args.elf32 else
              '.text\n.globl probe\n.type probe,@function\nprobe: lea _DYNAMIC(%rip), %rax\ncmp pointer(%rip), %rax\njne 1f\nmov $7,%eax\nret\n1: mov $9,%eax\nret\n')
    cases.append(('_DYNAMIC', '.dynamic', '.data', shared + '.data\npointer: ' + pointer + '_DYNAMIC\n', 'dynamic', True))
    for mode in ['gnu', 'lld']:
        for marker, section, source, assembly, kind, shared in cases:
            if marker == '__dso_handle' and mode == 'gnu':
                continue  # GNU does not define this name without CRT inputs; retained in census.
            for route in ['positional', 'include']:
                directory = gate.directory(f'{mode}-{route}-{marker}', (assembly + '.section .note.GNU-stack,"",@progbits\n').encode())
                if args.elf32:
                    base.checked([gate.assembler, '-m32', '-c', directory / 'input.s', '-o', directory / 'input.o'])
                rules = ['', f'NOCROSSREFS({source} {section})',
                         f'NOCROSSREFS_TO({section} {source})', f'NOCROSSREFS_TO({source} {section})', '']
                for edit, rule in enumerate(rules):
                    script = directory / 'restriction.ld'
                    script.write_text((rule or 'NOCROSSREFS()') + '\n')
                    if route == 'include':
                        wrapper = directory / 'include.ld'
                        wrapper.write_text(f'INCLUDE {script}\n')
                        script = wrapper
                    flags = [script]
                    if args.elf32:
                        flags = ['-m', 'elf_i386', *flags]
                    if shared:
                        flags = ['-shared', *flags]
                    def inspect(image):
                        data, wide, sections, value, owner = details(image, marker)
                        gate.rows[-1].setdefault('observed_symbols', {})[image.name] = dict(value=value, emitted_owner=owner)
                        # The ownership repair does not claim to repair unrelated
                        # generated symbol-table/scalar differences recorded here.
                        assert section in sections, (image, section)
                        if kind == 'array':
                            h = sections[section]
                            expected = h[3] + (h[5] if marker.endswith('_end') else 0)
                            assert value == expected, (image, marker, value, expected)
                        if kind == 'got':
                            h = sections[section]
                            assert h[3] <= value <= h[3] + h[5], (image, marker, value, h)
                            gate.rows[-1]['observed_symbols'][image.name]['section_offset'] = value - h[3]
                        if kind != 'dynamic':
                            h = sections[source]
                            size = 4 if args.elf32 or kind == 'tls' else 8
                            at = h[4] + (12 if source == '.text' else 0)
                            literal = int.from_bytes(data[at:at + size], 'little')
                            # GNU's TLS module-base symbol is TP-relative, while
                            # DTPOFF(module-base) is zero in both frontends.
                            expected = 0 if kind == 'tls' else value & ((1 << (size * 8)) - 1)
                            assert literal == expected, (image, literal, value)
                            gate.rows[-1]['observed_symbols'][image.name]['relocated_literal'] = literal
                        return dict(named_section_present=True, relocated_value_checked=kind != 'dynamic')
                    execute = None if args.elf32 else (lambda image: base.native_shared(image, b'probe')) if shared else owners.native
                    gate.link('generated-owner-' + kind, mode, directory, edit, flags, inspect, execute)
    gate.finish()


if __name__ == '__main__':
    main()
