"""Small independent ELF reader for the correctness-family fixtures."""
import mmap
import struct


class Elf:
    def __init__(self, path):
        # Sparse linker-script outputs may span the full 32-bit address space.
        # Keep their file bytes addressable without materializing every hole.
        with path.open('rb') as source:
            self.data = mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ)
        assert self.data[:4] == b'\x7fELF'
        self.wide = self.data[4] == 2
        endian = '<' if self.data[5] == 1 else '>'
        self.endian = endian
        h = struct.unpack_from(endian + ('HHIQQQIHHHHHH' if self.wide else 'HHIIIIIHHHHHH'), self.data, 16)
        self.entry, self.phoff, self.shoff = h[3:6]
        self.phentsize, self.phnum, self.shentsize, self.shnum, names = h[8:13]
        section_format = endian + ('IIQQQQIIQQ' if self.wide else 'IIIIIIIIII')
        self.headers = [struct.unpack_from(section_format, self.data, self.shoff + i * self.shentsize)
                        for i in range(self.shnum)]
        strings = self.section_bytes(self.headers[names]) if names else b''
        self.sections = {self.string(strings, h[0]): h for h in self.headers}
        self.segments = []
        for i in range(self.phnum):
            p = struct.unpack_from(endian + ('IIQQQQQQ' if self.wide else 'IIIIIIII'),
                                   self.data, self.phoff + i * self.phentsize)
            self.segments.append(p if self.wide else (p[0], p[6], *p[1:6], p[7]))

    @staticmethod
    def string(data, offset):
        return data[offset:data.index(0, offset)].decode(errors='replace')

    def section_bytes(self, header):
        if header[1] == 8:  # SHT_NOBITS occupies memory, not file bytes.
            return b''
        assert header[4] + header[5] <= len(self.data), 'section exceeds file'
        return self.data[header[4]:header[4] + header[5]]

    def symbols(self, dynamic=False):
        header = self.sections.get('.dynsym' if dynamic else '.symtab')
        if header is None:
            return {}
        strings = self.section_bytes(self.headers[header[6]])
        result = {}
        for at in range(header[4], header[4] + header[5], header[9]):
            s = struct.unpack_from(self.endian + ('IBBHQQ' if self.wide else 'IIIBBH'), self.data, at)
            name, info, other, section, value, size = s if self.wide else (s[0], s[3], s[4], s[5], s[1], s[2])
            if name:
                result[self.string(strings, name)] = (value, size, info & 15, info >> 4, section, other)
        return result

    def bytes_at(self, address, count):
        for kind, _, off, va, _, filesz, _, _ in self.segments:
            if kind == 1 and va <= address and address + count <= va + filesz:
                return self.data[off + address - va:off + address - va + count]
        raise AssertionError(f'unmapped file address {address:#x}+{count}')
