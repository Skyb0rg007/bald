#!/usr/bin/env python3
"""GNU PE replacement/INSERT scripts through the actual linker frontend."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()

def run(args, env=None):
    result = subprocess.run(list(map(str, args)), env=env, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace'))
    return result.stdout

def sections(image):
    pe = struct.unpack_from('<I', image, 60)[0]
    count = struct.unpack_from('<H', image, pe + 6)[0]
    size = struct.unpack_from('<H', image, pe + 20)[0]
    result = {}
    for i in range(count):
        off = pe + 24 + size + i * 40
        name = image[off:off+8].split(b'\0')[0]
        result[name] = (struct.unpack_from('<I', image, off + 12)[0],
                        struct.unpack_from('<I', image, off + 20)[0], i)
    return result

with tempfile.TemporaryDirectory(prefix='bald-pe-script-') as temporary:
    root = Path(temporary)
    linker = root / 'x86_64-w64-mingw32-ld'
    linker.symlink_to(binary)
    source = root / 'input.s'
    source.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n'
                      '.data\n.quad begin,end\n.section .mydata,"dw"\n.long 11,22\n')
    obj = root / 'input.o'
    run([os.environ.get('LLVM_MC', 'llvm-mc'), '-triple=x86_64-windows-gnu',
         '-filetype=obj', source, '-o', obj])
    verbose = run(['ld', '-m', 'i386pep', '--verbose']).decode()
    default = verbose.split('==================================================')[1]
    scripts = [
        ('replacement', default + '\nbegin = ADDR(.mydata); end = ADDR(.mydata) + SIZEOF(.mydata);\n'),
        ('after', 'SECTIONS { .mydata BLOCK(__section_alignment__) : { begin = .; KEEP(*(.mydata)) end = .; } } INSERT AFTER .data;'),
        ('before', 'SECTIONS { .mydata : { begin = .; *(.mydata) end = .; } } INSERT BEFORE .data;'),
    ]
    env = dict(os.environ, BALD_CACHE=str(root / 'cache'))
    script = root / 'script.x'
    output = root / 'out.exe'
    for name, text in scripts:
        script.write_text(text)
        for attempt in range(2):
            run([linker, '--no-fork', '-e', 'mainCRTStartup', '-T', script, obj, '-o', output], env)
            image = output.read_bytes()
            pe = struct.unpack_from('<I', image, 60)[0]
            base = struct.unpack_from('<Q', image, pe + 24 + 24)[0]
            table = sections(image)
            rva, file, index = table[b'.mydata']
            _, data, data_index = table[b'.data']
            assert image[file:file+8] == struct.pack('<II', 11, 22)
            assert struct.unpack_from('<QQ', image, data) == (base+rva, base+rva+8)
            if name == 'after':
                assert index == data_index + 1
            if name == 'before':
                assert index + 1 == data_index
            if name == 'replacement':
                _, rdata, _ = table[b'.rdata']
                assert struct.unpack_from('<QQQQ', image, rdata) == (2**64-1, 0, 2**64-1, 0)
    print('GNU PE script CLI: 6 fresh/repeated links and cached script edits passed')
