"""Output semantics for the cross-target audit performance controls."""
import re
import struct


class Elf:
    def __init__(self, path):
        self.data = path.read_bytes()
        if self.data[:5] != b'\x7fELF\x02':
            raise ValueError(f'expected ELF64: {path}')
        self.endian = '<' if self.data[5] == 1 else '>'
        unpack = lambda form, at: struct.unpack_from(self.endian + form, self.data, at)
        start = unpack('Q', 40)[0]
        stride, count, names = unpack('HHH', 58)
        self.headers = [unpack('IIQQQQIIQQ', start + index * stride) for index in range(count)]
        strings = self.body(self.headers[names])
        self.sections = {self.string(strings, header[0]): header for header in self.headers}

    @staticmethod
    def string(data, at):
        return data[at:data.index(b'\0', at)].decode()

    def body(self, section):
        return self.data[section[4]:section[4] + section[5]]

    def symbols(self, name):
        section = self.sections[name]
        strings = self.body(self.headers[section[6]])
        result = []
        for at in range(section[4], section[4] + section[5], 24):
            label, info, _, index, value, size = struct.unpack_from(self.endian + 'IBBHQQ', self.data, at)
            result.append(dict(name=self.string(strings, label), kind=info & 15,
                               section=index, value=value, size=size))
        return result

    def at(self, address, width):
        for section in self.headers:
            if section[2] & 2 and section[1] != 8 and section[3] <= address and address + width <= section[3] + section[5]:
                start = section[4] + address - section[3]
                return self.data[start:start + width]
        raise ValueError(f'unmapped output address {address:#x}')

    def word(self, address, width=8):
        return int.from_bytes(self.at(address, width), 'little' if self.endian == '<' else 'big')


def riscv_twins(image, run):
    elf = Elf(image)
    functions = [symbol for symbol in elf.symbols('.symtab') if symbol['kind'] == 2 and symbol['size']]
    dump = run(['readelf', '--debug-dump=info', image]).stdout.decode(errors='replace')
    start = None
    matched = 0
    overhangs = []
    zeroes = 0
    for line in dump.splitlines():
        if 'DW_AT_low_pc' in line:
            value = re.search(r'DW_AT_low_pc\s*:\s*(0x[0-9a-fA-F]+)', line)
            start = int(value[1], 16) if value else None
            zeroes += start == 0
        elif 'DW_AT_high_pc' in line:
            value = re.search(r'DW_AT_high_pc\s*:\s*(0x[0-9a-fA-F]+)', line)
            if start and value:
                function = next((f for f in functions if f['value'] <= start < f['value'] + f['size']), None)
                if function:
                    matched += 1
                    if start + int(value[1], 16) > function['value'] + function['size']:
                        overhangs.append(function['name'])
            start = None
        elif 'DW_AT_' in line:
            start = None
    return dict(passed='.debug_info' in elf.sections and matched >= 64 and not overhangs,
                matched_function_ranges=matched, tombstoned_low_pcs=zeroes,
                overhanging_ranges=len(overhangs), first_overhangs=overhangs[:8])


def riscv_ifunc(image):
    elf = Elf(image)
    symbols = {symbol['name']: symbol for symbol in elf.symbols('.symtab')}
    iplt = elf.sections['.iplt']
    equal = 0
    for index in range(200):
        pc = symbols[f'got_use{index}']['value']
        first, second = struct.unpack('<II', elf.at(pc, 8))
        high = struct.unpack('<i', struct.pack('<I', first & 0xfffff000))[0]
        low = second >> 20
        if low & 0x800:
            low -= 0x1000
        slot = pc + high + low
        table = elf.word(symbols[f'op_table{index}']['value'])
        equal += elf.word(slot) == table and iplt[3] <= table < iplt[3] + iplt[5]
    return dict(passed=equal == 200, equal_canonical_got_and_data_words=equal, expected=200)


def s390x_plt(image):
    elf = Elf(image)
    plt = elf.sections['.plt']
    table = elf.sections['.rela.plt']
    dynsyms = elf.symbols('.dynsym')
    symbols = {symbol['name']: symbol for symbol in elf.symbols('.symtab')}
    count = table[5] // 24
    geometry = plt[5] == 32 + count * 32
    names = 0
    lazy = 0
    if geometry:
        for index, at in enumerate(range(table[4], table[4] + table[5], 24)):
            slot, info, _ = struct.unpack_from('>QQq', elf.data, at)
            name = dynsyms[info >> 32]['name']
            pc = symbols['use_' + name]['value']
            encoded = elf.at(pc, 6)
            target = pc + int.from_bytes(encoded[2:], 'big', signed=True) * 2
            entry = plt[3] + 32 + index * 32
            names += encoded[:2] == b'\xc0\xe5' and target == entry
            lazy += elf.word(slot) == entry + 14 and elf.at(entry + 14, 2) == b'\x0d\x10'
    return dict(passed=count == 1024 and geometry and names == count and lazy == count,
                entries=count, abi_32_byte_geometry=geometry,
                calls_to_their_own_entries=names, correct_lazy_slots=lazy)


def ppc64_cfi(image, run):
    elf = Elf(image)
    glink = elf.sections['.glink'][3]
    dump = run(['readelf', '--debug-dump=frames', image]).stdout.decode(errors='replace')
    found = []
    for block in dump.split('\n\n'):
        bounds = re.search(r'\bFDE\b.*pc=([0-9a-f]+)\.\.([0-9a-f]+)', block)
        if bounds and int(bounds[1], 16) <= glink and glink + 24 < int(bounds[2], 16):
            found.append(block)
    saved = any('DW_CFA_register: r65 in r0' in block for block in found)
    restored = any('DW_CFA_restore_extended: r65' in block for block in found)
    return dict(passed=bool(found) and saved and restored, resolver_covering_fdes=len(found),
                tracks_saved_link_register=saved, restores_link_register=restored)


def check(case, image, run):
    if case == 'riscv-comdat-debug':
        return riscv_twins(image, run)
    if case == 'riscv-ifunc-canonical':
        return riscv_ifunc(image)
    if case == 's390x-plt-1024':
        return s390x_plt(image)
    if case == 'ppc64-glink-cfi':
        return ppc64_cfi(image, run)
    return None
