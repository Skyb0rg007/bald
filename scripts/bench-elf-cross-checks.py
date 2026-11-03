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


def riscv_default_ifunc(image):
    """Decode every call/address edge and the GNU loader's writable-slot boundary."""
    elf = Elf(image)
    plt, got, rela = (elf.sections[name] for name in ('.plt', '.got.plt', '.rela.plt'))
    dynsyms = elf.symbols('.dynsym')
    symbols = {symbol['name']: symbol for symbol in elf.symbols('.symtab')}
    dynamic = elf.sections['.dynamic']
    tags = dict(struct.unpack_from('<QQ', elf.data, at)
                for at in range(dynamic[4], dynamic[4] + dynamic[5], 16))
    count = rela[5] // 24
    geometry = plt[5] == 32 + 16 * count and got[5] == 16 + 8 * count
    tags_ok = (tags.get(3) == got[3] and tags.get(23) == rela[3]
               and tags.get(2) == rela[5] and tags.get(20) == 7)
    phoff = struct.unpack_from('<Q', elf.data, 32)[0]
    phentsize, phnum = struct.unpack_from('<HH', elf.data, 54)
    headers = [struct.unpack_from('<IIQQQQQQ', elf.data, phoff + i * phentsize)
               for i in range(phnum)]
    relro_ends = [header[3] + header[6] for header in headers if header[0] == 0x6474e552]
    boundary = any(header[0] == 0x6474e552 and header[3] <= got[3]
                   and header[3] + header[6] == got[3] + 16 for header in headers)

    def pair(address, rd, opcode, source):
        high, low = struct.unpack('<II', elf.at(address, 8))
        valid = ((high & 0xfff) == (rd << 7 | 0x17) and low & 0x7f == opcode
                 and (low >> 15) & 31 == source and (low >> 7) & 31 == rd
                 and (low >> 12) & 7 == (3 if opcode == 3 else 0))
        signed_high = struct.unpack('<i', struct.pack('<I', high & 0xfffff000))[0]
        signed_low = low >> 20
        if signed_low & 0x800:
            signed_low -= 0x1000
        return valid, address + signed_high + signed_low

    names, edges, loads, lazy = set(), 0, 0, 0
    for index, at in enumerate(range(rela[4], rela[4] + rela[5], 24)):
        slot, info, addend = struct.unpack_from('<QQq', elf.data, at)
        symbol = dynsyms[info >> 32]
        name = symbol['name']
        if not re.fullmatch(r'f[0-9]+', name) or symbol['kind'] != 10 or info & 0xffffffff != 5 or addend:
            continue
        names.add(name)
        entry = plt[3] + 32 + 16 * index
        pc = symbols['use' + name[1:]]['value']
        address_ok, address = pair(pc, 10, 0x13, 10)
        call_ok, call = pair(pc + 8, 1, 0x67, 1)
        load_ok, loaded_slot = pair(entry, 28, 3, 28)
        edges += address_ok and call_ok and address == symbol['value'] and call == entry
        loads += load_ok and slot == got[3] + 16 + index * 8 and loaded_slot == slot
        lazy += elf.word(slot) == plt[3]
    expected = {f'f{index}' for index in range(200)}
    reserved = elf.word(got[3]) in (0, 0xffffffffffffffff) and elf.word(got[3] + 8) == 0
    return dict(passed=count == 200 and geometry and tags_ok and boundary and names == expected
                and edges == count and loads == count and lazy == count and reserved,
                entries=count, named_ifunc_imports=len(names), calls_and_resolver_addresses_to_own_imports=edges,
                entries_loading_their_own_slots=loads, lazy_slots_at_plt0=lazy,
                correct_dynamic_tags=tags_ok, correct_32_16_8_geometry=geometry,
                reserved_loader_words_valid=reserved, reserved_words_inside_relro=boundary,
                got_plt_address=got[3], first_mutable_slot=got[3] + 16, relro_ends=relro_ends)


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
    if case == 'riscv-ifunc-default':
        return riscv_default_ifunc(image)
    if case == 'riscv-comdat-debug':
        return riscv_twins(image, run)
    if case == 'riscv-ifunc-canonical':
        return riscv_ifunc(image)
    if case == 's390x-plt-1024':
        return s390x_plt(image)
    if case == 'ppc64-glink-cfi':
        return ppc64_cfi(image, run)
    return None
