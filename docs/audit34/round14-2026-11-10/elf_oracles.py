"""Strict ELF projections for the specific predeclared metadata repairs.

Ignore physical file offsets, symbol/string-table serialization, and only the
named symbol attributes explicitly allowed by a control. Keep all section
content, section geometry, program geometry, entry point, and other symbols.
"""
import struct
from pathlib import Path


def elf(path):
    raw = Path(path).read_bytes()
    assert raw[:4] == b'\x7fELF'
    bits, endian = raw[4], '<' if raw[5] == 1 else '>'
    def unpack(fmt, at):
        return struct.unpack_from(endian + fmt, raw, at)
    if bits == 2:
        kind, machine, version, entry, phoff, shoff, flags, _, phsize, phcount, shsize, shcount, shstr = unpack('HHIQQQIHHHHHH', 16)
        heads = [unpack('IIQQQQIIQQ', shoff + i * shsize) for i in range(shcount)]
    else:
        assert bits == 1
        kind, machine, version, entry, phoff, shoff, flags, _, phsize, phcount, shsize, shcount, shstr = unpack('HHIIIIIHHHHHH', 16)
        heads = [unpack('IIIIIIIIII', shoff + i * shsize) for i in range(shcount)]
    names = raw[heads[shstr][4]:heads[shstr][4] + heads[shstr][5]]
    def cstr(table, at):
        return table[at:table.index(0, at)].decode('utf-8', errors='surrogateescape')
    secnames = [cstr(names, h[0]) for h in heads]
    sections = []
    symbols = []
    for index, h in enumerate(heads):
        name = secnames[index]
        data = b'' if h[1] == 8 else raw[h[4]:h[4] + h[5]]
        sections.append({'name': name, 'type': h[1], 'flags': h[2], 'address': h[3], 'size': h[5],
                         'align': h[8], 'entsize': h[9], 'data': data.hex()})
        if h[1] not in (2, 11):
            continue
        strings = heads[h[6]]
        table = raw[strings[4]:strings[4] + strings[5]]
        for at in range(h[4] + h[9], h[4] + h[5], h[9]):
            if bits == 2:
                nm, info, other, section, value, size = unpack('IBBHQQ', at)
            else:
                nm, value, size, info, other, section = unpack('IIIBBH', at)
            symbols.append({'table': name, 'name': cstr(table, nm), 'bind': info >> 4, 'type': info & 15,
                            'visibility': other & 3, 'other': other >> 2,
                            'section': secnames[section] if section < len(secnames) else section,
                            'value': value, 'size': size})
    programs = []
    for index in range(phcount):
        at = phoff + index * phsize
        if bits == 2:
            ty, fl, off, va, pa, fs, ms, al = unpack('IIQQQQQQ', at)
        else:
            ty, off, va, pa, fs, ms, fl, al = unpack('IIIIIIII', at)
        programs.append({'type': ty, 'flags': fl, 'address': va, 'paddr': pa,
                         'file_size': fs, 'memory_size': ms, 'align': al})
    return {'header': {'class': bits, 'endian': endian, 'type': kind, 'machine': machine,
                       'version': version, 'entry': entry, 'flags': flags},
            'sections': sections, 'symbols': symbols, 'programs': programs}


def metadata_projection(image, allowed_symbol_attrs):
    result = elf(image)
    # Raw symbol tables encode order/indices; strings encode serialization.
    # Their complete semantic symbols are retained separately below.
    result['sections'] = [s for s in result['sections'] if s['name'] not in {'.symtab', '.strtab', '.shstrtab'}]
    for symbol in result['symbols']:
        if symbol['name'] in allowed_symbol_attrs:
            for key in ('bind', 'type', 'visibility'):
                symbol[key] = 'DECLARED_ATTRIBUTE'
    result['symbols'].sort(key=repr)
    return result


def symbol_attrs(image, names):
    return {s['name']: {key: s[key] for key in ('bind', 'type', 'visibility', 'other')}
            for s in elf(image)['symbols'] if s['table'] == '.symtab' and s['name'] in names}


def tls_projection(image):
    """Independent LLD oracle for dead-GOT removal and IE-to-LE output.

    Require no GOT, exact relaxed text bytes, exact TLS template contents/
    alignment and symbol offsets, and the PT_TLS size/alignment. Default
    absolute VMAs/file-header conventions are outside this declared oracle.
    """
    result = elf(image)
    sections = result['sections']
    got = [s['name'] for s in sections if s['name'] in ('.got', '.got.plt') and s['size']]
    text = [s['data'] for s in sections if s['name'] == '.text']
    tls = [{key: s[key] for key in ('name', 'type', 'flags', 'size', 'align', 'data')}
           for s in sections if s['flags'] & 0x400 and s['size']]
    symbols = [{key: s[key] for key in ('name', 'type', 'section', 'value', 'size')}
               for s in result['symbols'] if s['type'] == 6 and s['bind'] != 0]
    symbols.sort(key=repr)
    programs = [{key: p[key] for key in ('type', 'flags', 'file_size', 'memory_size', 'align')}
                for p in result['programs'] if p['type'] == 7]
    return {'got_sections': got, 'text_bytes': text, 'tls_sections': tls,
            'tls_symbols': symbols, 'tls_programs': programs}
