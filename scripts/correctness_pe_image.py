"""Small independent PE decoder/loader model for correctness campaigns."""
import struct


class Pe:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.nt = struct.unpack_from('<I', self.data, 60)[0]
        optional = self.nt + 24
        self.bits = 64 if struct.unpack_from('<H', self.data, optional)[0] == 0x20b else 32
        self.width = self.bits // 8
        self.base = struct.unpack_from('<Q' if self.bits == 64 else '<I', self.data,
                                       optional + (24 if self.bits == 64 else 28))[0]
        self.dirs = optional + (112 if self.bits == 64 else 96)
        at = optional + struct.unpack_from('<H', self.data, self.nt + 20)[0]
        count = struct.unpack_from('<H', self.data, self.nt + 6)[0]
        self.sections = {}
        for i in range(count):
            row = at + i * 40
            name = self.data[row:row+8].rstrip(b'\0')
            self.sections[name] = struct.unpack_from('<4I', self.data, row+8)
        self.alignment = struct.unpack_from('<I', self.data, optional + 32)[0]
        size = struct.unpack_from('<I', self.data, optional + 56)[0]
        self.memory = bytearray(size)
        headers = struct.unpack_from('<I', self.data, optional + 60)[0]
        self.memory[:headers] = self.data[:headers]
        for virtual, rva, raw_size, raw in self.sections.values():
            assert raw + raw_size <= len(self.data)
            assert rva + max(virtual, raw_size) <= size
            self.memory[rva:rva+raw_size] = self.data[raw:raw+raw_size]

    def directory(self, index):
        return struct.unpack_from('<II', self.data, self.dirs + 8*index)

    def offset(self, rva, size=1):
        for virtual, address, raw_size, raw in self.sections.values():
            if address <= rva and rva + size <= address + raw_size:
                return raw + rva - address
        raise AssertionError(f'unbacked RVA {rva:x}/{size}')

    def integer(self, rva, width=None):
        width = width or self.width
        return int.from_bytes(self.memory[rva:rva+width], 'little')

    def imports(self):
        rva, size = self.directory(1)
        result = {}
        assert size >= 20 and size % 20 == 0
        for at in range(rva, rva+size, 20):
            row = struct.unpack_from('<5I', self.memory, at)
            if row == (0, 0, 0, 0, 0):
                assert at + 20 == rva + size
                break
            lookup, _, _, name, iat = row
            dll = bytes(self.memory[name:]).split(b'\0')[0].decode()
            for i in range(len(self.memory) // self.width):
                value = self.integer(lookup+i*self.width)
                if not value:
                    break
                if value >> (self.bits-1):
                    symbol = value & 0xffff
                else:
                    symbol = bytes(self.memory[value+2:]).split(b'\0')[0].decode()
                assert iat+i*self.width not in result
                result[iat+i*self.width] = (dll, symbol)
            else:
                raise AssertionError('unterminated ILT')
        else:
            raise AssertionError('unterminated import directory')
        return result

    def rebase(self, delta):
        rva, size = self.directory(5)
        end = rva + size
        sites = []
        while rva < end:
            page, length = struct.unpack_from('<II', self.memory, rva)
            assert length >= 8 and length % 2 == 0 and rva+length <= end
            for at in range(rva+8, rva+length, 2):
                entry = self.integer(at, 2)
                kind, site = entry >> 12, page + (entry & 4095)
                if not kind:
                    continue
                assert kind in (2, 3, 10), kind
                width = 8 if kind == 10 else 2 if kind == 2 else 4
                value = (self.integer(site, width) + delta) % (1 << (8*width))
                self.memory[site:site+width] = value.to_bytes(width, 'little')
                sites.append(site)
            rva += length
        assert rva == end
        self.base += delta
        return sites
