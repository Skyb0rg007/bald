"""Independent versioned ELF symbol facts used by resolution qualification."""
import struct


def versioned_symbols(image, base='xa'):
    strings = image.section_bytes(image.sections['.dynstr'])
    definitions = {}
    table = image.sections.get('.gnu.version_d')
    if table:
        data = image.section_bytes(table)
        at = 0
        while True:
            _, _, index, _, _, aux, following = struct.unpack_from(image.endian + '4H3I', data, at)
            name = struct.unpack_from(image.endian + 'I', data, at + aux)[0]
            definitions[index] = image.string(strings, name)
            if not following:
                break
            at += following
    symbols = image.sections['.dynsym']
    versions = image.section_bytes(image.sections['.gnu.version'])
    result = {}
    for index, at in enumerate(range(symbols[4], symbols[4] + symbols[5], symbols[9])):
        name, info, _, section, value, size = struct.unpack_from(image.endian + 'IBBHQQ', image.data, at)
        if not name or image.string(strings, name) != base:
            continue
        version = struct.unpack_from(image.endian + 'H', versions, index * 2)[0]
        label = base + ('@' if version & 0x8000 else '@@') + definitions.get(version & 0x7fff, '')
        result[label] = (info >> 4, info & 15, size, image.bytes_at(value, 8).hex() if section else None)
    return result
