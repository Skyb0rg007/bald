"""Small independent ELF decoder for finite correctness qualification fixtures."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, cwd, cache='off'):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=60,
                            env={**os.environ, 'BALD_CACHE': str(cache)})
    return dict(command=command, status=result.returncode, stderr_hex=result.stderr.hex())


def elf(path):
    data = Path(path).read_bytes()
    assert data[:4] == b'\x7fELF' and data[5] == 1
    wide = data[4] == 2
    offset = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    stride, count, names_index = struct.unpack_from('<HHH', data, 58 if wide else 46)
    headers = [struct.unpack_from('<IIQQQQIIQQ' if wide else '<IIIIIIIIII', data,
                                  offset + i * stride) for i in range(count)]
    names = headers[names_index]
    names = data[names[4]:names[4] + names[5]]
    section_names = [names[h[0]:].split(b'\0', 1)[0].decode() for h in headers]
    symbols, tables = {}, {}
    for index, h in enumerate(headers):
        if h[1] != 2:
            continue
        strings = headers[h[6]]
        strings = data[strings[4]:strings[4] + strings[5]]
        table = []
        for at in range(h[4], h[4] + h[5], h[9]):
            if wide:
                name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', data, at)
            else:
                name, value, size, info, other, section = struct.unpack_from('<IIIBBH', data, at)
            name = strings[name:].split(b'\0', 1)[0].decode()
            symbol = dict(name=name, value=value, size=size, type=info & 15,
                          binding=info >> 4, visibility=other & 3, section_index=section,
                          section=section_names[section] if 0 < section < len(headers) else
                          'COMMON' if section == 0xfff2 else 'ABS' if section == 0xfff1 else 'UNDEF')
            table.append(symbol)
            if name:
                symbols[name] = symbol
        tables[index] = table
    relocations = []
    for h in headers:
        if h[1] not in [4, 9]:
            continue
        for at in range(h[4], h[4] + h[5], h[9]):
            offset, info = struct.unpack_from('<QQ' if wide else '<II', data, at)
            symbol_index, typ = (info >> 32, info & 0xffffffff) if wide else (info >> 8, info & 255)
            addend = struct.unpack_from('<q' if wide else '<i', data, at + (16 if wide else 8))[0] if h[1] == 4 else None
            relocations.append(dict(source_section=section_names[h[7]], offset=offset, type=typ,
                                    symbol=tables[h[6]][symbol_index], addend=addend))
    return dict(elf_class=data[4], type=struct.unpack_from('<H', data, 16)[0],
                machine=struct.unpack_from('<H', data, 18)[0], symbols=symbols,
                sections={name: dict(index=i, type=h[1], flags=h[2], size=h[5], address=h[3],
                                     bytes_hex=None if h[1] == 8 else data[h[4]:h[4]+h[5]].hex())
                          for i, (name, h) in enumerate(zip(section_names, headers))},
                relocations=relocations)
