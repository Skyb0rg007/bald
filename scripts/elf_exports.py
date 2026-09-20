"""Numeric ELF dynamic export names, independent of readelf's OSABI formatting.

This is a name-retention check, not symbol-version or full ABI equivalence.
Requires section headers; supports ELF32/ELF64 and either byte order.
"""

import mmap
import struct


def dynamic_exports(path):
    with (
        open(path, "rb") as source,
        mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data,
    ):
        if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
            raise ValueError("unsupported ELF header")
        endian = "<" if data[5] == 1 else ">"
        wide = data[4] == 2
        header = struct.unpack_from(
            endian + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), data, 16
        )
        shoff, shentsize, shnum = header[5], header[10], header[11]
        section_format = endian + ("IIQQQQIIQQ" if wide else "IIIIIIIIII")
        section_size = struct.calcsize(section_format)
        if not shoff or shentsize < section_size:
            raise ValueError("ELF section headers required")
        if shnum == 0:
            shnum = struct.unpack_from(section_format, data, shoff)[5]
        if shoff + shentsize * shnum > len(data):
            raise ValueError("truncated ELF section table")
        sections = [
            struct.unpack_from(section_format, data, shoff + i * shentsize)
            for i in range(shnum)
        ]
        names = set()
        for section in sections:
            if section[1] != 11:  # SHT_DYNSYM
                continue
            offset, size, link, stride = section[4], section[5], section[6], section[9]
            expected = 24 if wide else 16
            if (
                stride < expected
                or size % stride
                or offset + size > len(data)
                or link >= len(sections)
            ):
                raise ValueError("invalid dynamic symbol table")
            strings = sections[link]
            string_start, string_size = strings[4], strings[5]
            if string_start + string_size > len(data):
                raise ValueError("truncated dynamic string table")
            for pos in range(offset, offset + size, stride):
                if wide:
                    name, info, other, index, _, _ = struct.unpack_from(
                        endian + "IBBHQQ", data, pos
                    )
                else:
                    name, _, _, info, other, index = struct.unpack_from(
                        endian + "IIIBBH", data, pos
                    )
                # GLOBAL, WEAK, GNU_UNIQUE; DEFAULT or PROTECTED; defined.
                if info >> 4 not in (1, 2, 10) or other & 3 not in (0, 3) or index == 0:
                    continue
                if name >= string_size:
                    raise ValueError("invalid dynamic symbol name")
                start = string_start + name
                end = data.find(b"\0", start, string_start + string_size)
                if end < 0:
                    raise ValueError("unterminated dynamic symbol name")
                names.add(data[start:end].decode("utf-8", errors="surrogateescape"))
        return names
