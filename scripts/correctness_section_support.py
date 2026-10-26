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
                table_index = (at - sh[4]) // sh[9]
                assert ((info >> 4) == 0) == (table_index < sh[7]), (p, label, table_index, sh[7], info)
                if label:
                    symbols[label] = dict(value=value, index=index, binding=info >> 4, visibility=other,
                                          table_index=table_index, first_global=sh[7])
    entry, phoff = struct.unpack_from('<QQ' if wide else '<II', b, 24)
    phstride, phcount = struct.unpack_from('<HH', b, 54 if wide else 42)
    program_headers=[]
    for i in range(phcount):
        if wide:
            values=struct.unpack_from('<IIQQQQQQ',b,phoff+i*phstride)
        else:
            t,o,v,p,f,m,flags,a=struct.unpack_from('<IIIIIIII',b,phoff+i*phstride)
            values=(t,flags,o,v,p,f,m,a)
        program_headers.append(dict(zip(['type','flags','offset','vaddr','paddr','filesz','memsz','align'],values)))
    return dict(sections=sections, symbols=symbols, entry=entry, program_headers=program_headers,
                file_size=len(b))



def write_report(path, report):
    import gzip
    import io
    import json
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix == '.gz':
        with gzip.GzipFile(filename=str(path), mode='wb', mtime=0) as raw:
            with io.TextIOWrapper(raw, encoding='utf-8') as text:
                json.dump(report, text, indent=2)
                text.write('\n')
    else:
        with path.open('w') as text:
            json.dump(report, text, indent=2)
            text.write('\n')


def tool_records(references, emulator=None):
    import shutil
    import subprocess
    from pathlib import Path
    records = {mode: {'path': str(path), 'sha256': digest(path),
                      'version': subprocess.check_output([str(path), '--version'], text=True)}
               for mode, path in references.items()}
    compiler = Path(shutil.which('clang')).resolve()
    records['compiler'] = {'path': str(compiler), 'sha256': digest(compiler),
                           'version': subprocess.check_output([str(compiler), '--version'], text=True)}
    if emulator is not None:
        records['elf32_executor'] = {'path': str(emulator), 'sha256': digest(emulator),
                                    'version': subprocess.check_output([str(emulator), '--version'], text=True)}
    return records


def execute_consumer(path, bits, emulator, run):
    command = [emulator, path] if bits == 32 and emulator is not None else [path]
    result = run(command)
    result['executor'] = 'qemu-i386' if bits == 32 and emulator is not None else 'host'
    return result


def valid_loads(image):
    for header in image['program_headers']:
        if header['type'] != 1:
            continue
        assert header['filesz'] <= header['memsz'], header
        assert header['offset'] + header['filesz'] <= image['file_size'], header
        if header['align'] > 1:
            assert header['vaddr'] % header['align'] == header['offset'] % header['align'], header
