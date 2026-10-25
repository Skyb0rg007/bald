"""Independent bounded CIE/FDE and .eh_frame_hdr decoding for correctness audits."""
import struct

from correctness_elf_support import Elf


class Cursor:
    def __init__(self, data, endian, address=0, start=0, end=None):
        self.data, self.endian, self.address = data, endian, address
        self.at, self.end = start, len(data) if end is None else end

    def integer(self, size, signed=False):
        assert self.at + size <= self.end
        value = int.from_bytes(self.data[self.at:self.at + size],
                               'little' if self.endian == '<' else 'big', signed=signed)
        self.at += size
        return value

    def leb(self, signed=False):
        value = 0
        for shift in range(0, 70, 7):
            byte = self.integer(1)
            value |= (byte & 127) << shift
            if byte & 128 == 0:
                return value - (1 << (shift + 7)) if signed and byte & 64 else value
        raise AssertionError('unterminated LEB')

    def pointer(self, encoding, width, base=0, nullable=False):
        assert encoding != 255
        form, application = encoding & 15, encoding & 0x70
        if application == 0x50:
            self.at += (-(self.address + self.at)) % width
            application = 0
        field = self.address + self.at
        if form in [1, 9]:
            value = self.leb(form == 9)
        else:
            size = {0: width, 2: 2, 3: 4, 4: 8, 10: 2, 11: 4, 12: 8}[form]
            value = self.integer(size, form >= 10)
        assert application in [0, 0x10, 0x30], hex(encoding)
        if value or not nullable:
            value += field if application == 0x10 else base if application == 0x30 else 0
        return value & ((1 << (width * 8)) - 1), bool(encoding & 128), field


def frames(image):
    elf = Elf(image)
    section = elf.sections['.eh_frame']
    data, address = elf.section_bytes(section), section[3]
    width = 8 if elf.wide else 4
    cies, fdes = {}, []
    at = 0
    while at + 4 <= len(data):
        length = struct.unpack_from(elf.endian + 'I', data, at)[0]
        if length == 0:
            break
        assert length != 0xffffffff and length >= 4 and at + 4 + length <= len(data)
        cursor = Cursor(data, elf.endian, address, at + 4, at + 4 + length)
        identifier = cursor.integer(4)
        if identifier == 0:
            version = cursor.integer(1)
            assert version in [1, 3]
            name_end = data.index(0, cursor.at, cursor.end)
            augmentation = data[cursor.at:name_end]
            cursor.at = name_end + 1
            cursor.leb()
            cursor.leb(True)
            cursor.integer(1) if version == 1 else cursor.leb()
            record = dict(augmentation=augmentation, function_encoding=0, lsda_encoding=255,
                          personality=None, size=length + 4)
            if augmentation.startswith(b'z'):
                amount = cursor.leb()
                end = cursor.at + amount
                assert end <= cursor.end
                cursor.end = end
            else:
                end = cursor.end
            for code in augmentation.removeprefix(b'z'):
                if code == ord('R'):
                    record['function_encoding'] = cursor.integer(1)
                elif code == ord('L'):
                    record['lsda_encoding'] = cursor.integer(1)
                elif code == ord('P'):
                    encoding_at = cursor.at
                    encoding = cursor.integer(1)
                    target, indirect, field = cursor.pointer(encoding, width, nullable=True)
                    record['personality'] = encoding, target, indirect, field, address + encoding_at
                else:
                    assert code in b'SBG'
            assert cursor.at == end
            cies[at] = record
        else:
            cie_offset = at + 4 - identifier
            cie = cies[cie_offset]
            pc, indirect, _ = cursor.pointer(cie['function_encoding'], width)
            assert not indirect
            extent, indirect, _ = cursor.pointer(cie['function_encoding'] & 15, width)
            assert not indirect
            lsda = None
            if cie['augmentation'].startswith(b'z'):
                amount = cursor.leb()
                end = cursor.at + amount
                assert end <= cursor.end
                cursor.end = end
                if cie['lsda_encoding'] != 255:
                    lsda = cursor.pointer(cie['lsda_encoding'], width, nullable=True)
                assert cursor.at == end
            fdes.append(dict(address=address + at, cie=cie_offset, pc=pc, extent=extent, lsda=lsda))
        at += length + 4
    return elf, cies, fdes


def check_header(elf, fdes):
    section = elf.sections['.eh_frame_hdr']
    cursor = Cursor(elf.section_bytes(section), elf.endian, section[3])
    assert cursor.integer(1) == 1
    eh_encoding, count_encoding, table_encoding = [cursor.integer(1) for _ in range(3)]
    pointer, indirect, _ = cursor.pointer(eh_encoding, 8 if elf.wide else 4, section[3])
    assert not indirect and pointer == elf.sections['.eh_frame'][3]
    count, indirect, _ = cursor.pointer(count_encoding, 8 if elf.wide else 4, section[3])
    assert not indirect and count == len(fdes)
    entries = []
    for _ in range(count):
        pc, indirect, _ = cursor.pointer(table_encoding, 8 if elf.wide else 4, section[3])
        assert not indirect
        fde, indirect, _ = cursor.pointer(table_encoding, 8 if elf.wide else 4, section[3])
        assert not indirect
        entries.append((pc, fde))
    assert entries == sorted((record['pc'], record['address']) for record in fdes)
