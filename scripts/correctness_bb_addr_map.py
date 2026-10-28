"""Independent readers for the ordinary LLVM 15--23 basic-block map format.

This deliberately rejects optional PGO/hash/CFG payloads rather than guessing
through them. The correctness and performance fixtures request plain maps.
"""
import struct
from correctness_completion_support import elf


def decode(path):
    """Return function records, with BB offsets relative to their function."""
    image = elf(path)
    sections = image['sections']
    symbols = {}
    range_symbols = {}
    for table, strings in [('.symtab', '.strtab'), ('.dynsym', '.dynstr')]:
        if table not in sections:
            continue
        names = sections[strings][1]
        header, data = sections[table]
        fmt = image['endian'] + ('IBBHQQ' if image['bits'] == 64 else 'IIIBBH')
        for at in range(0, len(data), header[9]):
            values = struct.unpack_from(fmt, data, at)
            if image['bits'] == 64:
                name, info, _, section, value, size = values
            else:
                name, value, size, info, _, section = values
            if section != 0 and size and info & 15 in (0, 2):
                name = names[name:].split(b'\0', 1)[0].decode()
                range_symbols[value] = (name, size)
                if info & 15 == 2:
                    symbols[value] = (name, size)
    payload = sections['.llvm_bb_addr_map'][1]
    cursor = 0

    def fixed(width):
        nonlocal cursor
        end = cursor + width
        assert end <= len(payload), 'truncated BB address map'
        result = int.from_bytes(payload[cursor:end],
                                'little' if image['endian'] == '<' else 'big')
        cursor = end
        return result

    def uleb():
        value = 0
        for shift in range(0, 70, 7):
            byte = fixed(1)
            value |= (byte & 127) << shift
            if not byte & 128:
                return value
        raise AssertionError('overlong BB-map ULEB128')

    records = []
    while cursor < len(payload):
        version = fixed(1)
        assert version in (1, 2, 3, 4, 5), f'unsupported BB-map version {version}'
        features = fixed(2 if version >= 5 else 1)
        # Multi-range and callsite offsets are structurally decoded below.
        assert features & ~0x28 == 0, f'unsupported BB-map features {features:#x}'
        ranges = uleb() if features & 8 else 1
        blocks = []
        range_records = []
        address = None
        for _ in range(ranges):
            base = fixed(image['bits'] // 8)
            if address is None:
                address = base
            end = base - address
            count = uleb()
            assert base in range_symbols, f'BB range {base:#x} lacks a sized symbol'
            range_name, range_size = range_symbols[base]
            first_block = len(blocks)
            for index in range(count):
                identifier = uleb() if version >= 2 else index
                offset = end + uleb()
                callsite_offsets = []
                callsite_end = 0
                if features & 32:
                    for _ in range(uleb()):
                        callsite_end += uleb()
                        callsite_offsets.append(callsite_end)
                size = callsite_end + uleb()
                metadata = uleb()
                blocks.append(dict(id=identifier, offset=offset, size=size,
                                   metadata=metadata, callsites=callsite_offsets))
                end = offset + size
            range_records.append(dict(address=base, name=range_name, size=range_size,
                                      first_block=first_block, count=count))
        assert address in symbols, f'map address {address:#x} has no function symbol'
        name, size = symbols[address]
        records.append(dict(name=name, address=address, size=size, version=version,
                            features=features, blocks=blocks, ranges=range_records))
    assert records, 'empty BB address map'
    return records


def validate(path, expected_functions=None, minimum_blocks=1):
    """Check real addresses, instruction intervals and x86 return metadata."""
    image = elf(path)
    records = decode(path)
    if expected_functions is not None:
        assert {record['name'] for record in records} == set(expected_functions)
    for record in records:
        blocks = record['blocks']
        assert len(blocks) >= minimum_blocks, record
        assert len({block['id'] for block in blocks}) == len(blocks), record
        intervals = []
        for bb_range in record['ranges']:
            first, count = bb_range['first_block'], bb_range['count']
            previous_end = bb_range['address'] - record['address']
            for block in blocks[first:first + count]:
                start, size = block['offset'], block['size']
                assert size > 0 and previous_end <= start, record
                relative_end = record['address'] + start + size - bb_range['address']
                assert 0 < relative_end <= bb_range['size'], record
                absolute_end = record['address'] + start + size
                intervals.append((absolute_end - size, absolute_end))
                if block['metadata'] & 1:
                    section = next(((header, data) for header, data in image['sections'].values()
                                    if header[3] <= absolute_end - 1 < header[3] + len(data)), None)
                    assert section is not None, record
                    # These fixtures are x86 leaf functions. RET must terminate
                    # any BB whose metadata advertises HasReturn.
                    if struct.unpack_from(image['endian'] + 'H', image['data'], 18)[0] in (3, 62):
                        header, data = section
                        assert data[absolute_end - header[3] - 1] in (0xc3, 0xcb), record
                previous_end = start + size
            assert record['address'] + previous_end == bb_range['address'] + bb_range['size'], record
        ordered = sorted(intervals)
        assert all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:])), record
    return records


def normalize(path):
    """Comparable same-backend facts, independent of link-time placement."""
    return sorted((record['name'], record['size'],
                   tuple((block['id'], block['offset'], block['size'],
                          block['metadata'], tuple(block['callsites']))
                         for block in record['blocks']))
                  for record in validate(path))


def validate_instructions(path, records=None):
    """Verify BB interval endpoints against an independent disassembler."""
    import re
    import subprocess
    records = validate(path) if records is None else records
    dump = subprocess.check_output(['llvm-objdump', '--no-show-raw-insn', '-d', path], text=True)
    starts = {int(address, 16) for address in re.findall(r'^\s*([0-9a-fA-F]+):', dump, re.M)}
    ends = starts | {part['address'] + part['size'] for record in records for part in record['ranges']}
    for record in records:
        for block in record['blocks']:
            start = record['address'] + block['offset']
            assert start in starts and start + block['size'] in ends, (record, block)
    return records
