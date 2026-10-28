"""GNU unwind pointer fixtures and independent F1145 field checks."""
import struct
from correctness_elf_support import Elf
from correctness_unwind import frames, check_header


def source(encoding=0x1b, personality=True, binding='global', addend=0,
           define=True, runtime=False):
    name = 'through' if runtime else 'probe'
    body = 'push %rbp; mov %rsp,%rbp; call raise_it@PLT; leave; ret' if runtime else 'ret'
    text = f'.section .text.{name},"ax",@progbits\n.globl {name}\n.type {name},@function\n{name}:\n.Lbegin:\n{body}\n.Lend:\n.size {name},.-{name}\n'
    if personality:
        declaration = {'global': '.globl personality', 'hidden': '.globl personality\n.hidden personality',
                       'local': '', 'weak-undefined': '.weak personality'}[binding]
        text += declaration + '\n'
        if define and not runtime:
            text += '.section .text.personality,"ax",@progbits\n.type personality,@function\npersonality:ret\n'
    text += '.section .eh_frame,"a",@progbits\n.balign 4\n.Lcie:\n.long .Lcie_end-.Lcie-4\n.long 0\n.byte 1\n'
    text += '.asciz "zPR"\n' if personality else '.asciz "zR"\n'
    text += '.uleb128 1\n.sleb128 -8\n.byte 16\n'
    if personality:
        text += f'.uleb128 6\n.byte 0x9b\n.long personality@GOTPCREL{addend:+d}\n'
    else:
        text += '.uleb128 1\n'
    text += f'.byte {encoding}\n.byte 0x0c\n.uleb128 7\n.uleb128 8\n.byte 0x90\n.uleb128 1\n.balign 4\n.Lcie_end:\n'
    word = '.short' if encoding & 15 in [2, 10] else '.long'
    text += '.Lfde:\n.long .Lfde_end-.Lfde-4\n.long .Lfde+4-.Lcie\n'
    text += f'{word} .Lbegin-.\n{word} .Lend-.Lbegin\n.uleb128 0\n'
    if runtime:
        text += '.byte 0x41,0x0e\n.uleb128 16\n.byte 0x86\n.uleb128 2\n.byte 0x43,0x0d\n.uleb128 6\n'
    text += '.balign 4\n.Lfde_end:\n.section .note.GNU-stack,"",@progbits\n'
    return text


def flags(audit, mode, positive=False):
    result = ['--eh-frame-hdr', '-e', 'probe']
    if mode != 'exec':
        result += ['-pie' if mode == 'pie' else '-shared']
    if positive:
        result += ['-Ttext=0x414000', '--section-start=.eh_frame=0x410000',
                   '--section-start=.eh_frame_hdr=0x420000']
    return result


def linked(audit, objects, options=(), reference=False, output='image'):
    result, path = audit.link('bald', objects, options, reference=reference, output=output)
    audit.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
    return path


def relocations(elf, section='.rela.dyn'):
    table = elf.sections.get(section)
    if table is None:
        return []
    symbols = elf.headers[table[6]]
    strings = elf.section_bytes(elf.headers[symbols[6]])
    result = []
    for offset in range(table[4], table[4] + table[5], 24):
        address, info, addend = struct.unpack_from('<QQq', elf.data, offset)
        name = struct.unpack_from('<I', elf.data, symbols[4] + (info >> 32) * symbols[9])[0]
        result.append((address, info & 0xffffffff, elf.string(strings, name), addend))
    return result


def inspect(audit, path, personality=True, binding='global', mode='exec', addend=0,
            encoding=0x1b, function='probe', positive=True):
    elf, cies, fdes = frames(path)
    symbols = elf.symbols()
    record = next(record for record in fdes if record['pc'] == symbols[function][0])
    audit.assertGreater(record['extent'], 0)
    audit.assertEqual(cies[record['cie']]['function_encoding'], encoding)
    check_header(elf, fdes)
    if encoding == 0x12 and positive:
        audit.assertLess(elf.sections['.eh_frame'][3], symbols[function][0])
    if personality:
        cie = cies[record['cie']]
        enc, target, indirect, field, _ = cie['personality']
        audit.assertEqual(enc, 0x9b)
        audit.assertTrue(indirect)
        got = elf.sections['.got']
        audit.assertEqual(got[5], 8)
        slot = got[3]
        audit.assertEqual(target, slot + addend)
        audit.assertEqual(int.from_bytes(elf.bytes_at(field, 4), 'little', signed=True), slot + addend - field)
        value = int.from_bytes(elf.bytes_at(slot, 8), 'little')
        dynamic = [entry for entry in relocations(elf) if entry[0] == slot]
        if binding == 'weak-undefined':
            audit.assertEqual(value, 0)
        elif mode == 'shared' and binding == 'global':
            # Bald eagerly initializes owned slots; GLOB_DAT overwrites this
            # value before use, while GNU starts at zero.
            audit.assertIn(value, [0, symbols['personality'][0]])
            audit.assertTrue(any(kind == 6 and name == 'personality' and add == 0
                                 for _, kind, name, add in dynamic), dynamic)
        else:
            audit.assertEqual(value, symbols['personality'][0])
            if mode != 'exec':
                audit.assertTrue(any(kind == 8 and add == symbols['personality'][0]
                                     for _, kind, _, add in dynamic), dynamic)
    return elf, record


def basic(audit):
    for mode in ['exec', 'pie', 'shared']:
        obj = audit.obj('got-smoke', source())
        for reference in [True, False]:
            path = linked(audit, [obj], flags(audit, mode), reference)
            inspect(audit, path, mode=mode)
        for encoding in [0x12, 0x1a]:
            obj = audit.obj('short-smoke', source(encoding, personality=False))
            for reference in [True, False]:
                path = linked(audit, [obj], flags(audit, mode, encoding == 0x12), reference)
                inspect(audit, path, personality=False, encoding=encoding)
