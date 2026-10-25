"""Independent bounded CodeView graph decoder for the completion fixtures."""
import struct


def numeric(record, at):
    leaf = struct.unpack_from('<H', record, at)[0]
    if leaf < 0x8000:
        return leaf, at + 2
    widths = {0x8000: (1, True), 0x8001: (2, True), 0x8002: (2, False),
              0x8003: (4, True), 0x8004: (4, False), 0x8009: (8, True), 0x800a: (8, False)}
    width, signed = widths[leaf]
    assert at + 2 + width <= len(record)
    return int.from_bytes(record[at+2:at+2+width], 'little', signed=signed), at + 2 + width


def text(record, at):
    end = record.index(0, at)
    return record[at:end].decode(), end + 1


class Graph:
    def __init__(self, streams):
        self.tables = []
        for stream in [streams[2], streams[4]]:
            header, begin, end, size = struct.unpack_from('<4I', stream, 4)
            assert begin == 0x1000 and header + size <= len(stream)
            at, table = header, {}
            for index in range(begin, end):
                length, kind = struct.unpack_from('<HH', stream, at)
                assert length >= 2 and at + length + 2 <= header + size
                table[index] = (kind, stream[at:at+length+2])
                at += length + 2
            assert at == header + size
            self.tables.append(table)
        for namespace, table in enumerate(self.tables):
            for index, (kind, record) in table.items():
                for target_namespace, reference in self.references(namespace, kind, record):
                    assert reference < 0x1000 or reference in self.tables[target_namespace], (namespace, index, kind, reference)

    def fields(self, record):
        at, result = 4, []
        while at < len(record):
            if record[at] >= 0xf0:
                count = record[at] & 15
                assert count and at + count <= len(record)
                assert record[at:at+count] == bytes(range(0xf0+count, 0xf0, -1))
                at += count
                continue
            kind = struct.unpack_from('<H', record, at)[0]
            if kind in [0x150d, 0x150e, 0x1510]:
                type_id = struct.unpack_from('<I', record, at + 4)[0]
                end = at + 8
                offset = None
                if kind == 0x150d: offset, end = numeric(record, end)
                name, end = text(record, end)
                result.append((kind, type_id, offset, name))
                at = end
            else:
                raise AssertionError(('unexpected field-list kind', hex(kind)))
        return result

    def references(self, namespace, kind, record):
        u32 = lambda at: struct.unpack_from('<I', record, at)[0]
        if namespace == 0:
            fixed = {0x1001: [4], 0x1002: [4], 0x1008: [4, 12], 0x1009: [4, 8, 12, 20],
                     0x1205: [4], 0x1503: [4, 8], 0x1504: [8, 12, 16], 0x1505: [8, 12, 16],
                     0x1506: [8], 0x1507: [8, 12], 0x150a: [4]}
            if kind in fixed: return [(0, u32(at)) for at in fixed[kind]]
            if kind == 0x1201: return [(0, u32(8+4*i)) for i in range(u32(4))]
            if kind == 0x1203: return [(0, field[1]) for field in self.fields(record)]
        else:
            if kind == 0x1601: return [(1, u32(4)), (0, u32(8))]
            if kind == 0x1602: return [(0, u32(4)), (0, u32(8))]
            if kind == 0x1603: return [(1, u32(6+4*i)) for i in range(struct.unpack_from('<H', record, 4)[0])]
            if kind == 0x1604: return [(1, u32(8+4*i)) for i in range(u32(4))]
            if kind == 0x1605: text(record, 8); return [(1, u32(4))]
            if kind == 0x1606: return [(0, u32(4)), (1, u32(8))]
        raise AssertionError(('unexpected CodeView type kind', namespace, hex(kind)))

    def signature(self, index, seen=()):
        if index < 0x1000: return ('primitive', index)
        kind, record = self.tables[0][index]
        u32 = lambda at: struct.unpack_from('<I', record, at)[0]
        assert len(seen) < 32
        if kind in [0x1504, 0x1505, 0x1506]:
            offset = 12 if kind == 0x1506 else 20
            size, at = numeric(record, offset)
            name, _ = text(record, at)
            properties = struct.unpack_from('<H', record, 6)[0]
            if properties & 0x80 or index in seen: return ('forward', name)
            members = []
            if u32(8):
                for field_kind, type_id, field_offset, field_name in self.fields(self.tables[0][u32(8)][1]):
                    members.append((field_kind, field_name, field_offset, self.signature(type_id, (*seen, index))))
            return ('aggregate', name, size, tuple(members))
        if kind == 0x1002: return ('pointer', self.signature(u32(4), (*seen, index)))
        if kind == 0x1001: return ('modifier', u32(8) & 0xffff, self.signature(u32(4), (*seen, index)))
        if kind == 0x1503:
            size, _ = numeric(record, 12)
            return ('array', size, self.signature(u32(4), (*seen, index)))
        raise AssertionError(('unexpected reachable data type', hex(kind)))


def global_data_signatures(streams, names):
    graph = Graph(streams)
    dbi = streams[3]
    gsi_id, symbols_id = struct.unpack_from('<H', dbi, 12)[0], struct.unpack_from('<H', dbi, 20)[0]
    gsi, symbols = streams[gsi_id], streams[symbols_id]
    size = struct.unpack_from('<I', gsi, 8)[0]
    assert size % 8 == 0
    result = {}
    for at in range(16, 16 + size, 8):
        offset = struct.unpack_from('<I', gsi, at)[0] - 1
        length, kind = struct.unpack_from('<HH', symbols, offset)
        assert offset + length + 2 <= len(symbols)
        record = symbols[offset:offset+length+2]
        if kind in [0x110d, 0x1113]:
            name, _ = text(record, 14)
            if name in names:
                assert name not in result
                result[name] = graph.signature(struct.unpack_from('<I', record, 4)[0])
    assert set(result) == set(names), (result.keys(), names)
    return result
