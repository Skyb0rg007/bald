"""Raw GC/typed-reference Wasm objects with padded type relocations, for benchmarks."""
import os
import subprocess


def leb(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    return bytes(out + bytes([n]))


def signed(n):
    out = bytearray()
    while True:
        byte = n & 127
        n >>= 7
        if (n == 0 and byte < 64) or (n == -1 and byte >= 64):
            return bytes(out + bytes([byte]))
        out.append(byte | 128)


def blob(b):
    return leb(len(b)) + b


def name(s):
    return blob(s.encode())


def section(kind, b):
    return bytes([kind]) + blob(b)


def vec(items):
    return leb(len(items)) + b''.join(items)


def ref(index, nullable=True):
    return bytes([0x63 if nullable else 0x64]) + signed(index)


def func(params=(), results=()):
    return b'\x60' + vec(params) + vec(results)


I32 = b'\x7f'
STRUCT = b'\x5f\x01\x7f\x00'
ARRAY = b'\x5e\x7f\x01'


class Body:
    def __init__(self, locals_bytes=b'\x00'):
        self.data = bytearray(locals_bytes)
        self.relocs = []

    def op(self, b):
        self.data.extend(b)
        return self

    def index(self, kind, index, value=None):
        self.relocs.append((kind, len(self.data), index))
        value = index if value is None else value
        self.data.extend([(value >> (7 * i)) & 127 | (128 if i < 4 else 0) for i in range(5)])
        return self

    def end(self):
        return self.op(b'\x0b')

    def data_index(self, index):
        return self.op(leb(index))


class GcFixture:
    """Writes objects into ``directory`` and runs linked modules under Node (``NODE``)."""

    def __init__(self, directory):
        self.dir = directory

    def object(self, label, types, functions=(), elements=()):
        parts = [section(1, vec(types))]
        if functions:
            parts.append(section(3, vec([leb(t) for _, t, _ in functions])))
        symbols = []
        names = {}
        for i, (n, _, _) in enumerate(functions):
            names[n] = len(symbols)
            symbols.append(b'\x00' + leb(0) + leb(i) + name(n))
        if elements:
            parts.append(section(9, vec(elements)))
        code_section = len(parts)
        code = bytearray(leb(len(functions)))
        relocations = []
        for _, _, body in functions:
            code.extend(leb(len(body.data)))
            offset = len(code)
            for kind, pos, index in body.relocs:
                if isinstance(index, str):
                    index = names[index]
                relocations.append(bytes([kind]) + leb(offset + pos) + leb(index))
            code.extend(body.data)
        if functions:
            parts.append(section(10, code))
        parts.append(section(0, name('linking') + b'\x02' + section(8, vec(symbols))))
        if relocations:
            parts.append(section(0, name('reloc.CODE') + leb(code_section) + vec(relocations)))
        features = ['gc', 'reference-types', 'typed-function-references', 'atomics', 'bulk-memory']
        parts.append(section(0, name('target_features') + vec([b'+' + name(f) for f in features])))
        path = self.dir / (label + '.o')
        path.write_bytes(b'\0asm\x01\0\0\0' + b''.join(parts))
        return path

    def execute(self, path, expression='e.result()', expected='42'):
        js = ("const e=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1])),{})"
              ".exports; console.log(" + expression + ");")
        p = subprocess.run([os.environ.get('NODE', 'node'), '-e', js, str(path)], capture_output=True, text=True)
        if p.returncode != 0 or p.stdout.strip() != expected:
            raise AssertionError(f'{path}: {p.stdout.strip()!r} != {expected!r}: {p.stderr}')
