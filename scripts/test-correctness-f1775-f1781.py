#!/usr/bin/env python3
"""Focused compatibility regressions for F1775–F1781."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
env = dict(os.environ, BALD_CACHE='off')
def run(args, ok=True):
    p = subprocess.run(list(map(str, args)), capture_output=True, env=env, timeout=90)
    assert (p.returncode == 0) == ok, (args, p.stderr.decode(errors='replace'))
    return p

def symbol_type(path, name, kind):
    data = bytearray(path.read_bytes())
    shoff = struct.unpack_from('<Q', data, 40)[0]
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * 64) for i in range(struct.unpack_from('<H', data, 60)[0])]
    for section in sections:
        if section[1] != 2: continue
        strings = sections[section[6]]
        names = data[strings[4]:strings[4]+strings[5]]
        for at in range(section[4], section[4]+section[5], 24):
            index = struct.unpack_from('<I', data, at)[0]
            if names[index:].split(b'\0', 1)[0] == name.encode():
                data[at+4] = (data[at+4] & 0xf0) | kind
                path.write_bytes(data)
                return
    raise AssertionError(name)

with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    for mode in ('ld', 'ld.lld'):
        (d / mode).symlink_to(binary)
    def obj(name, text, target='x86_64-linux-gnu'):
        s = d / (name + '.s'); s.write_text(text)
        o = d / (name + '.o')
        run(['clang', '--target=' + target, '-c', s, '-o', o])
        return o
    def link(mode, objects, flags=(), ok=True):
        return run([d / mode, *flags, *objects, '-o', d / 'out'], ok)
    ref = obj('ref', '.text\n.globl _start\n_start: mov tv@gottpoff(%rip),%rax\n')
    symbol_type(ref, 'tv', 0)
    tls = obj('tls', '.section .tdata,"awT",@progbits\n.globl tv\n.type tv,@tls_object\ntv: .long 10\n')
    link('ld.lld', [ref, tls]); link('ld', [ref, tls], ok=False)
    main = obj('main', '.text\n.globl main\nmain: mov tv@gottpoff(%rip),%rcx\n mov %fs:(%rcx),%eax\n ret\n.section .note.GNU-stack,"",@progbits\n')
    symbol_type(main, 'tv', 0)
    run(['clang', '--ld-path=' + str(d / 'ld.lld'), main, tls, '-o', d / 'tls-run'])
    assert subprocess.run([d / 'tls-run'], timeout=30).returncode == 10
    untyped = obj('untyped', '.data\n.globl tv\ntv: .long 10\n')
    tlsref = obj('tlsref', '.text\n.globl _start\n_start: mov tv@gottpoff(%rip),%rax\n.type tv,@tls_object\n')
    link('ld.lld', [tlsref, untyped])
    typed = obj('typed', '.text\n.globl _start\n_start: mov tv@gottpoff(%rip),%rax\n.type tv,@object\n')
    symbol_type(typed, 'tv', 1)
    link('ld.lld', [typed, tls], ok=False)
    # Mutate relocation metadata, leaving the actual records intact.
    ordinary = obj("ordinary", ".text\n.globl _start\n_start: mov value(%rip),%eax\n.data\nvalue: .long 42\n")
    raw = bytearray(ordinary.read_bytes())
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    count = struct.unpack_from('<H', raw, 60)[0]
    for field, values in [(40, [0, 1]), (56, [0, 32])]:
        for value in values:
            data = bytearray(raw)
            for i in range(count):
                at = shoff + i * 64
                if struct.unpack_from('<I', data, at + 4)[0] == 4:
                    struct.pack_into('<I' if field == 40 else '<Q', data, at + field, value)
            patched = d / 'patched.o'; patched.write_bytes(data)
            link('ld.lld', [patched])
            link('ld', [patched], ok=False)
    for section in ('.gnu.warning.helper', '.gnu_debuglink'):
        o = obj('discard', '.text\n.globl _start\n_start: lea payload(%rip),%rax\n.section ' + section + (',"a",@progbits\npayload:' if section.startswith('.gnu.warning') else ',"",@progbits\npayload:') + ' .asciz "payload"\n')
        p = link('ld', [o], ok=False)
        assert b'discarded section' in p.stderr, p.stderr
        link('ld.lld', [o])
    for form in ('tprel', 'tlsgd'):
        o = obj('ppc', '.text\n.globl _start\n_start: addis 3,30,tv@got@' + form + '@ha\n.section .tdata,"awT",@progbits\n.globl tv\ntv: .long 10\n', 'powerpc-linux-gnu')
        p = link('ld.lld', [o], ok=False)
        assert b'unknown relocation' in p.stderr, p.stderr
    for target, emulation, base_symbol in [('i686-windows-gnu', 'i386pe', '___ImageBase'), ('x86_64-windows-gnu', 'i386pep', '__ImageBase')]:
        text = '.text\n.globl entry\nentry: ret\n.data\n.long ' + base_symbol + '@SECREL32\n.secidx ' + base_symbol + '\n'
        if emulation == 'i386pe': text += '.long _etext\n'
        o = obj('pe', text, target)
        flags = ['-m', emulation, '-e', 'entry', '--image-base', '0x400000', '--output-def', d / 'out.def']
        link('ld', [o], flags)
        assert (d / 'out.def').read_text().startswith('EXPORTS\n')
        data = (d / 'out').read_bytes(); pe = struct.unpack_from('<I', data, 60)[0]
        n = struct.unpack_from('<H', data, pe + 6)[0]
        table = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
        text_end = None
        for i in range(n):
            at = table + i * 40
            if data[at:at+8].rstrip(b'\0') == b'.text':
                size, rva = struct.unpack_from('<II', data, at+8)
                text_end = 0x400000 + rva + size
        for i in range(n):
            at = table + i * 40
            if data[at:at+8].rstrip(b'\0') == b'.data':
                off = struct.unpack_from('<I', data, at+20)[0]
                assert struct.unpack_from('<IH', data, off) == (0x400000, 0)
                if emulation == 'i386pe':
                    assert struct.unpack_from('<I', data, off+6)[0] == text_end
        definition = d / 'named.def'; definition.write_text('LIBRARY named.dll\n')
        link('ld', [o, definition], flags)
        assert (d / 'out.def').read_text().startswith('LIBRARY "named.dll" BASE=0x400000\n')
print('F1775–F1781 passed')
