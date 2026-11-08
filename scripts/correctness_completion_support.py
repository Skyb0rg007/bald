"""Independent binary readers and retained/fresh controls for F36--F74 audits."""
import json
import os
import shutil
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from reference_lld import reference_lld
from script_support import require_gnu_ld
from clang_features import clang_for


class Audit(unittest.TestCase):
    binary = None

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-completion-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ['bald', 'ld.lld', 'lld-link', 'ld64.lld', 'wasm-ld']:
            (self.root / name).symlink_to(self.binary)
        (self.root / 'fresh').mkdir()
        self.routes = []

    def tool(self, args, cache=False):
        if args[0] == 'objcopy' and not shutil.which('objcopy'):
            objcopy = shutil.which('gobjcopy')
            if objcopy is None and '--compress-debug-sections=zlib-gnu' in args:
                self.skipTest('legacy zlib-gnu compression requires GNU objcopy (gobjcopy)')
            args = [objcopy or 'llvm-objcopy', *args[1:]]
        return subprocess.run(list(map(str, args)), cwd=self.root,
                              env=dict(os.environ, BALD_CACHE=str(self.root / 'cache') if cache else 'off'),
                              capture_output=True, timeout=90)

    def checked(self, args):
        result = self.tool(args)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result.stdout

    def obj(self, name, source, target='x86_64-linux-gnu', flags=(), compiler=None):
        path = self.root / (name + '.s')
        path.write_text(source)
        output = path.with_suffix('.o')
        if compiler is None:
            compiler = (clang_for(22, 'CREL assembly') if any('--crel' in flag for flag in flags)
                        else os.environ.get('CLANG', 'clang'))
        self.checked([compiler, f'--target={target}', '-c', *flags, path, '-o', output])
        return output

    def link(self, flavor, objects, flags=(), output='out', warm=False, reference=False):
        destination = self.root / output
        if reference:
            if flavor == 'bald':
                require_gnu_ld(self)
            binary = 'ld' if flavor == 'bald' else reference_lld(flavor)
            process = []
        else:
            binary = self.root / flavor
            process = [] if flavor == 'wasm-ld' else ['--no-fork']
            process += ['--threads=1']
            if warm:
                process += ['--stats', '--incremental'] if flavor != 'lld-link' else ['--stats', '/incremental']
        output_flags = ['/out:' + str(destination)] if flavor == 'lld-link' else ['-o', str(destination)]
        result = self.tool([binary, *process, *flags, *objects, *output_flags], cache=warm)
        if warm:
            entry = {'test': self.id(), 'flags': list(map(str, flags)), 'status': result.returncode,
                     'stderr': result.stderr.decode(errors='replace')}
            self.routes.append(entry)
            if os.environ.get('BALD_COMPLETION_ROUTES'):
                with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                    stream.write(json.dumps(entry) + '\n')
        return result, destination

    def compare(self, flavor, objects, flags=(), success=True):
        old = (self.root / 'out').read_bytes() if (self.root / 'out').exists() else None
        retained, image = self.link(flavor, objects, flags, warm=True)
        incremental = ['/incremental'] if flavor == 'lld-link' else ['--incremental']
        fresh, cold = self.link(flavor, objects, [*flags, *incremental], output='fresh/out')
        self.assertEqual(retained.returncode == 0, success, retained.stderr.decode(errors='replace'))
        self.assertEqual(fresh.returncode == 0, success, fresh.stderr.decode(errors='replace'))
        if success:
            self.assertEqual(image.read_bytes(), cold.read_bytes())
        elif old is not None and image.exists():
            self.assertEqual(image.read_bytes(), old)
        return image, retained.stderr.decode(errors='replace')


def elf(path):
    data = path.read_bytes()
    assert data[:4] == b'\x7fELF'
    bits, endian = (32 if data[4] == 1 else 64), ('<' if data[5] == 1 else '>')
    if bits == 64:
        phoff, shoff = struct.unpack_from(endian + 'QQ', data, 32)
        flags = struct.unpack_from(endian + 'I', data, 48)[0]
        phsize, phcount, shsize, shcount, names = struct.unpack_from(endian + '5H', data, 54)
        fmt = 'IIQQQQIIQQ'
    else:
        phoff, shoff, flags = struct.unpack_from(endian + 'III', data, 28)
        phsize, phcount, shsize, shcount, names = struct.unpack_from(endian + '5H', data, 42)
        fmt = '10I'
    zero = struct.unpack_from(endian + fmt, data, shoff)
    shcount = zero[5] if shcount == 0 else shcount
    names = zero[6] if names == 0xffff else names
    rows = [struct.unpack_from(endian + fmt, data, shoff + i * shsize) for i in range(shcount)]
    strings = data[rows[names][4]:rows[names][4] + rows[names][5]]
    sections = {strings[r[0]:].split(b'\0', 1)[0].decode(): (r, data[r[4]:r[4] + r[5]] if r[1] != 8 else b'') for r in rows}
    programs = []
    for i in range(phcount):
        row = struct.unpack_from(endian + ('II6Q' if bits == 64 else '8I'), data, phoff + i * phsize)
        programs.append(row if bits == 64 else (row[0], row[6], *row[1:6], row[7]))
    return {'data': data, 'bits': bits, 'endian': endian, 'flags': flags, 'sections': sections, 'programs': programs}


def elf_symbols(parsed):
    row, data = parsed['sections']['.symtab']
    strings = list(parsed['sections'].values())[row[6]][1]
    result = {}
    for at in range(0, len(data), row[9]):
        if parsed['bits'] == 64:
            name, info, other, index, value, size = struct.unpack_from(parsed['endian'] + 'IBBHQQ', data, at)
        else:
            name, value, size, info, other, index = struct.unpack_from(parsed['endian'] + 'IIIBBH', data, at)
        result[strings[name:].split(b'\0', 1)[0].decode()] = (value, index, info >> 4, other & 3, info & 15)
    return result


def macho(path):
    data = path.read_bytes()
    commands, sections, symbols = [], {}, {}
    at = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, at)
        assert size >= 8 and size % 8 == 0 and at + size <= len(data)
        commands.append((cmd, data[at:at + size]))
        if cmd == 0x19:
            for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                s = at + 72 + i * 80
                name = tuple(data[s + n:s + n + 16].split(b'\0', 1)[0].decode() for n in [16, 0])
                addr, extent, offset = struct.unpack_from('<QQI', data, s + 32)
                flags = struct.unpack_from('<I', data, s + 64)[0]
                sections[name] = (addr, extent, flags, data[offset:offset + extent] if flags & 0xff != 1 else b'')
        elif cmd == 2:
            symoff, count, stroff = struct.unpack_from('<III', data, at + 8)
            for i in range(count):
                name, kind, section, desc, value = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
                if not kind & 0xe0:
                    label = data[stroff + name:].split(b'\0', 1)[0].decode()
                    symbols[label] = (kind, section, desc, value)
        at += size
    assert at == 32 + struct.unpack_from('<I', data, 20)[0]
    return {'commands': commands, 'sections': sections, 'symbols': symbols}


def elf_object(path, sections, symbols=(), bits=64, big=False, machine=62, flags=0, extra_sections=(), companion_first=False):
    """Build ELF relocatables independently, including extended section indexes."""
    endian = '>' if big else '<'
    rows = [dict(section) for section in sections]
    strings = bytearray(b'\0')
    names = []
    for symbol in symbols:
        names.append(len(strings))
        strings.extend(symbol['name'].encode() + b'\0')
    rows += [{'name': '.strtab', 'type': 3, 'data': bytes(strings)}]
    indices = {row['name']: i + 1 for i, row in enumerate(rows)}
    symtab = bytearray(24 if bits == 64 else 16)
    extended = [0]
    for name, symbol in zip(names, symbols):
        section = symbol.get('section', 0)
        index = indices[section] if isinstance(section, str) else section
        ext = symbol.get('extended', False) or (isinstance(section, str) and index >= 0xff00)
        info = symbol.get('binding', 1) << 4 | symbol.get('type', 1)
        value, size = symbol.get('value', 0), symbol.get('size', 0)
        other = symbol.get('visibility', 0)
        fields = (name, info, other, 0xffff if ext else index, value, size) if bits == 64 else (name, value, size, info, other, 0xffff if ext else index)
        symtab.extend(struct.pack(endian + ('IBBHQQ' if bits == 64 else 'IIIBBH'), *fields))
        extended.append(index if ext else 0)
    rows.append({'name': '.symtab', 'type': 2, 'data': bytes(symtab), 'link': '.strtab',
                 'info': 1, 'align': bits // 8, 'entsize': 24 if bits == 64 else 16})
    if any(extended):
        rows.append({'name': '.symtab_shndx', 'type': 18, 'data': struct.pack(endian + f'{len(extended)}I', *extended),
                     'link': '.symtab', 'align': 4, 'entsize': 4})
        if companion_first:
            rows[-2], rows[-1] = rows[-1], rows[-2]
    rows.extend(dict(row) for row in extra_sections)
    rows.append({'name': '.shstrtab', 'type': 3, 'data': b''})
    indices = {row['name']: i + 1 for i, row in enumerate(rows)}
    shstrings = bytearray(b'\0')
    for row in rows:
        row['name_offset'] = len(shstrings)
        shstrings.extend(row['name'].encode() + b'\0')
    rows[-1]['data'] = bytes(shstrings)
    header_size, section_size = (64, 64) if bits == 64 else (52, 40)
    output = bytearray(header_size)
    headers = []
    count = len(rows) + 1
    zero = [0] * 10
    zero[5] = count if count >= 0xff00 else 0
    zero[6] = indices['.shstrtab'] if indices['.shstrtab'] >= 0xff00 else 0
    headers.append(zero)
    for row in rows:
        align = row.get('align', 1)
        output.extend(bytes((-len(output)) % align))
        offset = len(output)
        data = row.get('data', b'')
        if row['type'] != 8:
            output.extend(data)
        link, info = row.get('link', 0), row.get('info', 0)
        link = indices[link] if isinstance(link, str) else link
        info = indices[info] if isinstance(info, str) else info
        headers.append([row['name_offset'], row['type'], row.get('flags', 0), 0, offset,
                        row.get('size', len(data)), link, info, align, row.get('entsize', 0)])
    output.extend(bytes((-len(output)) % (bits // 8)))
    shoff = len(output)
    for row in headers:
        output.extend(struct.pack(endian + ('IIQQQQIIQQ' if bits == 64 else '10I'), *row))
    ident = b'\x7fELF' + bytes([2 if bits == 64 else 1, 2 if big else 1, 1, 0]) + bytes(8)
    fields = [1, machine, 1, 0, 0, shoff, flags, header_size, 0, 0, section_size,
              0 if count >= 0xff00 else count,
              0xffff if indices['.shstrtab'] >= 0xff00 else indices['.shstrtab']]
    output[:header_size] = ident + struct.pack(endian + ('HHIQQQIHHHHHH' if bits == 64 else 'HHIIIIIHHHHHH'), *fields)
    path.write_bytes(output)
    return path
