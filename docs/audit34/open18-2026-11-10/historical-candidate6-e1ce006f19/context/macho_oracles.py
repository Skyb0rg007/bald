"""Mach-O section-order oracle for selected SCALE03.

Compare ordered section names to LLD. Retain all user-section contents after
normalizing absolute pointers to section/offset pairs, and all defined symbols.
Only VM placement/order may differ from the baseline, as the repair requires.
"""
import struct
from pathlib import Path


def macho(path):
    raw = Path(path).read_bytes()
    assert struct.unpack_from('<I', raw)[0] == 0xfeedfacf
    _, cpu, subtype, kind, commands, _, flags, _ = struct.unpack_from('<8I', raw)
    sections = []
    symtab = None
    at = 32
    def name(value):
        return value.split(b'\0', 1)[0].decode()
    for _ in range(commands):
        command, size = struct.unpack_from('<II', raw, at)
        if command == 0x19:
            segment = struct.unpack_from('<II16sQQQQiiII', raw, at)
            for index in range(segment[-2]):
                data = struct.unpack_from('<16s16sQQIIIIIIII', raw, at + 72 + index * 80)
                sect, seg, addr, length, offset, align, _, _, secflags, r1, r2, r3 = data
                sections.append({'segment': name(seg), 'name': name(sect), 'address': addr,
                                 'size': length, 'align': align, 'flags': secflags,
                                 'data': bytes(length) if secflags & 0xff in (1, 0xc, 0x12) else raw[offset:offset + length]})
        elif command == 2:
            symtab = struct.unpack_from('<IIIIII', raw, at)[2:]
        at += size
    def pointer(value):
        for sec in sections:
            if sec['address'] <= value < sec['address'] + sec['size']:
                return (sec['segment'], sec['name'], value - sec['address'])
        return ('literal', value)
    projected = []
    for sec in sections:
        content = sec['data']
        if sec['segment'] in ('__DATA', '__DATA_CONST'):
            units = [pointer(struct.unpack_from('<Q', content, index)[0]) for index in range(0, len(content) // 8 * 8, 8)]
            data = {'words': units, 'tail': content[len(content) // 8 * 8:].hex()}
        else:
            data = content.hex()
        projected.append({key: sec[key] for key in ('segment', 'name', 'size', 'align', 'flags')} | {'data': data})
    symbols = []
    if symtab:
        offset, count, strings, size = symtab
        table = raw[strings:strings + size]
        for index in range(count):
            string, ty, section, desc, value = struct.unpack_from('<IBBHQ', raw, offset + index * 16)
            if ty & 0xe != 0xe:
                continue
            key = table[string:table.index(0, string)].decode('utf-8', errors='surrogateescape')
            symbols.append({'name': key, 'type': ty, 'desc': desc, 'value': pointer(value)})
    return {'header': {'cpu': cpu, 'subtype': subtype, 'kind': kind, 'flags': flags},
            'section_order': [(s['segment'], s['name']) for s in sections],
            'sections': sorted(projected, key=lambda s: (s['segment'], s['name'])),
            'symbols': sorted(symbols, key=repr)}
