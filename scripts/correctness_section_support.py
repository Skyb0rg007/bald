"""Small independent ELF32/64 decoder shared by the section repair oracles."""
import hashlib
import struct


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def facts(p):
    b = p.read_bytes()
    wide = b[4] == 2
    offset = struct.unpack_from('<Q' if wide else '<I', b, 40 if wide else 32)[0]
    stride, count, labels = struct.unpack_from('<HHH', b, 58 if wide else 46)
    fmt = '<IIQQQQIIQQ' if wide else '<IIIIIIIIII'
    h = [struct.unpack_from(fmt, b, offset + i * stride) for i in range(count)]
    strings = b[h[labels][4]:h[labels][4] + h[labels][5]]
    sections, symbols = {}, {}
    for sh in h:
        name = strings[sh[0]:].split(b'\0', 1)[0].decode(errors='backslashreplace')
        sections[name] = dict(type=sh[1], flags=sh[2], address=sh[3], size=sh[5], align=sh[8],
                              bytes=(b[sh[4]:sh[4] + sh[5]].hex() if sh[1] != 8 else 'NOBITS'))
        if sh[1] == 2:
            st = h[sh[6]]
            names = b[st[4]:st[4] + st[5]]
            for at in range(sh[4], sh[4] + sh[5], sh[9]):
                if wide:
                    n, info, other, index, value, size = struct.unpack_from('<IBBHQQ', b, at)
                else:
                    n, value, size, info, other, index = struct.unpack_from('<IIIBBH', b, at)
                label = names[n:].split(b'\0', 1)[0].decode(errors='backslashreplace')
                if label:
                    symbols[label] = dict(value=value, index=index, binding=info >> 4, visibility=other)
    return dict(sections=sections, symbols=symbols)

