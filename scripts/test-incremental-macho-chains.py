#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Cross-target incremental chain decoding, authentication and addend oracles."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())
def u32(b, p): return struct.unpack_from('<I', b, p)[0]
def u64(b, p): return struct.unpack_from('<Q', b, p)[0]
def signed(v, bits): return v - (1 << bits) if v & (1 << (bits - 1)) else v

def commands(b):
    p = 32
    for _ in range(u32(b, 16)):
        yield u32(b, p), p
        p += u32(b, p + 4)

def sections(b):
    for kind, p in commands(b):
        if kind == 0x19:
            for i in range(u32(b, p + 64)):
                at = p + 72 + i * 80
                yield b[at:at + 16].split(b'\0')[0].decode(), at

def symbols(b):
    for kind, p in commands(b):
        if kind == 2:
            strings, result = u32(b, p + 16), {}
            for i in range(u32(b, p + 12)):
                at = u32(b, p + 8) + i * 16
                name = strings + u32(b, at)
                end = b.index(0, name)
                result[b[name:end].decode()] = u64(b, at + 8)
            return result
    raise AssertionError('missing symbol table')

def file_offset(b, address):
    for kind, p in commands(b):
        if kind == 0x19:
            start, size = u64(b, p + 24), u64(b, p + 48)
            if start <= address < start + size:
                return u64(b, p + 40) + address - start
    raise AssertionError(f'unmapped address {address:x}')

def decoded_chains(b):
    base = next(u64(b, p + 24) for kind, p in commands(b)
                if kind == 0x19 and b[p + 8:p + 24].split(b'\0')[0] == b'__TEXT')
    command = next(p for kind, p in commands(b) if kind == 0x80000034)
    at = u32(b, command + 8)
    blob = b[at:at + u32(b, command + 12)]
    starts, imports, names, fmt = [u32(blob, p) for p in [4, 8, 12, 20]]
    width = {1: 4, 2: 8, 3: 16}[fmt]
    def binding(index):
        assert index < u32(blob, 16)
        at = imports + index * width
        field = u64(blob, at) if fmt == 3 else u32(blob, at)
        raw = field & (0xffff if fmt == 3 else 0xff)
        ordinal = raw - (65536 if fmt == 3 else 256) if raw > (65520 if fmt == 3 else 240) else raw
        weak = bool(field & (1 << (16 if fmt == 3 else 8)))
        name = names + (field >> (32 if fmt == 3 else 9))
        end = blob.index(0, name)
        addend = signed(u64(blob, at + 8), 64) if fmt == 3 else signed(u32(blob, at + 4), 32) if fmt == 2 else 0
        return blob[name:end].decode(), ordinal, weak, addend
    result = {}
    for i in range(u32(blob, starts)):
        info = u32(blob, starts + 4 + i * 4)
        if not info: continue
        p = starts + info
        page_size, pointer_format = struct.unpack_from('<HH', blob, p + 4)
        assert pointer_format in [2, 6, 12]
        arm = pointer_format == 12
        for page in range(struct.unpack_from('<H', blob, p + 20)[0]):
            first = struct.unpack_from('<H', blob, p + 22 + page * 2)[0]
            if first == 0xffff: continue
            assert not first & 0x8000, 'unexpected multiple chains'
            offset, visited = first, set()
            while True:
                assert offset not in visited and offset < page_size
                visited.add(offset)
                address = base + u64(blob, p + 8) + page * page_size + offset
                word = u64(b, file_offset(b, address))
                auth = ((word >> 49) & 3, (word >> 32) & 0xffff, (word >> 48) & 1) if arm and word >> 63 else None
                if word >> (62 if arm else 63) & 1:
                    name, ordinal, weak, addend = binding(word & (0xffffff if not arm else 0xffffff))
                    inline = 0 if auth else signed((word >> 32) & 0x7ffff, 19) if arm else (word >> 24) & 0xff
                    value = ('bind', name, ordinal, weak, addend + inline, auth)
                else:
                    target = word & 0xffffffff if auth else ((word & 0x7ffffffffff) | (((word >> 43) & 0xff) << 56)) if arm else ((word & 0xfffffffff) | (((word >> 36) & 0xff) << 56))
                    value = ('rebase', ((0 if pointer_format == 2 else base) + target) & 0xffffffffffffffff, auth)
                result[address] = value
                distance = (word >> 51) & (0x7ff if arm else 0xfff)
                if not distance: break
                offset += distance * (8 if arm else 4)
    return result, fmt

def verify_signature(image):
    command = next(p for kind, p in commands(image) if kind == 0x1d)
    start, size = u32(image, command + 8), u32(image, command + 12)
    signature = image[start:start+size]
    be = lambda p: struct.unpack_from('>I', signature, p)[0]
    assert be(0) == 0xfade0cc0
    for index in range(be(8)):
        if be(12+index*8) != 0: continue
        offset = be(16+index*8)
        code = signature[offset:]
        word = lambda p: struct.unpack_from('>I', code, p)[0]
        assert word(0) == 0xfade0c02
        hashes, count, limit = word(16), word(28), word(32)
        hash_size, hash_type, page = code[36], code[37], 1 << code[39]
        assert hash_type == 2 and hash_size == 32 and limit == start
        assert count == (limit+page-1)//page
        for slot in range(count):
            expected = hashlib.sha256(image[slot*page:min((slot+1)*page, limit)]).digest()
            assert code[hashes+slot*hash_size:hashes+(slot+1)*hash_size] == expected
        return
    raise AssertionError('missing code directory')

class ChainTests(unittest.TestCase):
    def exercise(self, arch, authenticated, first_pointer=False, dynamic=False, only_rebases=False, wide=False, versioned=False, late=False, huge=False, executable=False):
        with tempfile.TemporaryDirectory(prefix='bald-incr-chains-') as directory:
            d = Path(directory)
            (d/'scratch').mkdir()
            def run(args, fresh=False):
                p = subprocess.run(args, cwd=d, env=dict(os.environ, DEBUGINFOD_URLS='', RAYON_NUM_THREADS='1',
                                   BALD_CACHE='0' if fresh else str(d/'cache')), capture_output=True, timeout=60)
                self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
                return p.stderr.decode(errors='replace')
            def compile_unit(name, source):
                (d/f'{name}.s').write_text(source)
                run(['clang', '-target', f'{arch}-apple-macos13', '-c', f'{name}.s', '-o', f'{name}.o'])
                if versioned:
                    obj = bytearray((d/f'{name}.o').read_bytes())
                    struct.pack_into('<I', obj, 8, u32(obj, 8) | 0x80000000)
                    (d/f'{name}.o').write_bytes(obj)
            if not dynamic and not only_rebases:
                compile_unit('provider', '.text\n.globl _imported\n_imported: ret\n')
                run([BINARY, '--no-fork', '-arch', arch, '-platform_version', 'macos', '13', '13',
                     '-dylib', '-install_name', '/test-provider.dylib', 'provider.o', '-o', 'provider.dylib'], True)
            providers = [] if dynamic or only_rebases else ['provider.dylib']
            if executable:
                (d/'libSystem.tbd').write_text("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n")
                providers += ['-L.', '-lSystem']
            if wide:
                stubs = []
                target = 'x86_64-macos' if arch == 'x86_64' else 'arm64-macos'
                for index in range(240):
                    stub = d/f'library-{index}.tbd'
                    stub.write_text(f"--- !tapi-tbd\ntbd-version: 4\ntargets: [ {target} ]\ninstall-name: '{stub}'\nexports:\n  - targets: [ {target} ]\n    symbols: [ _unused_{index} ]\n...\n")
                    stubs.append(stub.name)
                providers = stubs + providers
            ordinal = -2 if dynamic else 241 if wide else 1
            hold = '' if only_rebases else '.globl _hold_import\n_hold_import: ' + ('jmp' if arch == 'x86_64' else 'b') + ' _imported\n'
            if not first_pointer or late:
                compile_unit('fixed', '.text\n.globl _stable\n_stable: ret\n.data\n.p2align 3\n'
                             '.globl _keep_ptr\n_keep_ptr: .quad _stable\n' + ('.space 32768,0x55\n' if late else '') + '.text\n' + hold + '.subsections_via_symbols\n')
            else:
                compile_unit('fixed', '.text\n.globl _stable\n_stable: ret\n' + hold + '.subsections_via_symbols\n' + ('.zerofill __DATA,__bss,_huge,8589934592,4\n' if huge else ''))
            values = [0, 0, 300, -8, (1 << 31)-1, 0, 0, 7] if authenticated else [0, 7, 300, -8, 1 << 40, 0, 0, 300]
            if only_rebases: values = [0, 0, 3, -1, 0, 0, 0, 1]
            for step, addend in enumerate(values):
                empty = (first_pointer and step == 0) or step == 6
                code = f'mov w0, #{step+7}\n' + 'nop\n' * step if arch != 'x86_64' else f'movl ${step+7}, %eax\n' + 'nop\n' * step
                source = '.text\n.globl _strong\n_strong: ' + code + 'ret\n.data\n.p2align 3\n'
                bound = '0' if empty else '_stable' if only_rebases else f'_imported+{0 if authenticated else addend}'
                second_addend = 0 if only_rebases else addend * 2
                second = '0' if empty else '_stable' if only_rebases else f'_imported+{second_addend}'
                source += '.globl _rebase, _bind, _bind_two\n_rebase: .quad ' + ('0' if empty else '_strong') + '\n_bind: .quad ' + bound + '\n_bind_two: .quad ' + second + '\n.subsections_via_symbols\n'
                compile_unit('edit', source)
                scheme = (step % 4, (0xbeef + step) & 0xffff, step % 2)
                if authenticated and not empty:
                    obj = bytearray((d/'edit.o').read_bytes())
                    at = dict(sections(obj))['__data']
                    for i in range(u32(obj, at + 60)):
                        r = u32(obj, at + 56) + i * 8
                        pos, info = u32(obj, r), u32(obj, r + 4)
                        if pos >= 16: continue
                        struct.pack_into('<I', obj, r + 4, (info & 0x0fffffff) | (11 << 28))
                        value = (scheme[0] << 49) | (scheme[1] << 32) | (scheme[2] << 48) | (addend & 0xffffffff)
                        struct.pack_into('<Q', obj, u32(obj, at + 48) + pos, value)
                    (d/'edit.o').write_bytes(obj)
                flags = [BINARY, '--no-fork', '--threads=1', '--stats', '--incremental', '-arch', arch,
                         '-platform_version', 'macos', '13', '13',
                         *(['-e', '_stable', '-pagezero_size', '0'] if executable else ['-dylib', '-install_name', '/test.dylib']),
                         '-adhoc_codesign', '-undefined', 'dynamic_lookup', 'fixed.o', 'edit.o', *providers]
                log = run([*flags, '-o', 'out.dylib'])
                run([*flags, '-o', 'scratch/out.dylib'], True)
                if step: self.assertIn('patch-link:', log)
                image, fresh = [(d/p).read_bytes() for p in ['out.dylib', 'scratch/out.dylib']]
                self.assertEqual(u32(image, 8) & 0x00ffffff, 2 if arch == 'arm64e' else 3 if arch == 'x86_64' else 0)
                if versioned: self.assertEqual(u32(image, 8), 0x81000002)  # canonical arm64e ABI v1
                verify_signature(image)
                verify_signature(fresh)
                current, fmt = decoded_chains(image)
                full, _ = decoded_chains(fresh)
                syms, full_syms = symbols(image), symbols(fresh)
                if not empty:
                    expected_auth = scheme if authenticated else None
                    rebase_addend = addend if authenticated else 0
                    self.assertEqual(current[syms['_rebase']], ('rebase', syms['_strong'] + rebase_addend, expected_auth))
                    if only_rebases:
                        self.assertEqual(current[syms['_bind']], ('rebase', syms['_stable'] + rebase_addend, expected_auth))
                    else:
                        self.assertEqual(current[syms['_bind']], ('bind', '_imported', ordinal, False, addend, expected_auth))
                    if only_rebases:
                        self.assertEqual(current[syms['_bind_two']], ('rebase', syms['_stable'], None))
                    else:
                        self.assertEqual(current[syms['_bind_two']], ('bind', '_imported', ordinal, False, second_addend, None))
                    for name in ['_rebase', '_bind', '_bind_two']:
                        # The loader meaning matches a full link even when
                        # retained import indices differ from fresh indices.
                        a, b = current[syms[name]], full[full_syms[name]]
                        self.assertEqual(a[0], b[0])
                        self.assertEqual(a[2:], b[2:])
                    if addend == 1 << 40 or wide: self.assertEqual(fmt, 3)
                if empty:
                    for name in ['_rebase', '_bind', '_bind_two']:
                        self.assertNotIn(syms[name], current)
                        self.assertEqual(u64(image, file_offset(image, syms[name])), 0)
                if not first_pointer or late:
                    self.assertEqual(current[syms['_keep_ptr']], ('rebase', syms['_stable'], None))
                width = 8 + step * 4 if arch != 'x86_64' else 6 + step
                at, full_at = file_offset(image, syms['_strong']), file_offset(fresh, full_syms['_strong'])
                self.assertEqual(image[at:at+width], fresh[full_at:full_at+width])
                self.assertIn('null-link:', run([*flags, '-o', 'out.dylib']))

    def test_late_x64_page(self): self.exercise('x86_64', False, True, late=True)
    def test_late_arm64_page(self): self.exercise('arm64', False, True, late=True)
    def test_late_arm64e_page(self): self.exercise('arm64e', True, True, late=True)
    def test_huge_bss_first_fixups(self): self.exercise('arm64e', True, True, only_rebases=True, huge=True)
    def test_zero_pagezero_executable(self): self.exercise('arm64e', True, True, only_rebases=True, executable=True)
    def test_authenticated_pointers(self): self.exercise('arm64e', True)
    def test_arm64_addends(self): self.exercise('arm64', False)
    def test_x64_addends(self): self.exercise('x86_64', False)
    def test_first_arm64_pointer(self): self.exercise('arm64', False, True)
    def test_versioned_empty_authenticated_chains(self): self.exercise('arm64e', True, True, only_rebases=True, versioned=True)
    def test_wide_arm64_ordinal(self): self.exercise('arm64', False, wide=True)
    def test_wide_authenticated_ordinal(self): self.exercise('arm64e', True, wide=True)
    def test_wide_x64_ordinal(self): self.exercise('x86_64', False, wide=True)
    def test_entirely_first_authenticated_fixups(self): self.exercise('arm64e', True, True, only_rebases=True)
    def test_entirely_first_arm64_fixups(self): self.exercise('arm64', False, True, only_rebases=True)
    def test_dynamic_authenticated_pointer(self): self.exercise('arm64e', True, dynamic=True)
    def test_first_authenticated_pointer(self): self.exercise('arm64e', True, True)

if __name__ == '__main__': unittest.main()
