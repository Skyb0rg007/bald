#!/usr/bin/env python3
"""Full-link structural/reference regressions for correctness findings F440–F451.

Accepts a universal bald, or --format plus a matching standalone. Artifacts and
reference diagnostics are retained under --out; no network or SDK is needed.
"""
import argparse
import errno
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from reference_lld import reference_lld


def run(argv, ok=True, env=None):
    if env is None:
        env = {**os.environ, "BALD_CACHE": "0"}
    result = subprocess.run([str(a) for a in argv], capture_output=True, env=env)
    if ok and result.returncode:
        raise AssertionError(f'{argv}:\n{result.stderr.decode(errors="replace")}')
    return result


def elf(path):
    data = path.read_bytes()
    wide = data[4] == 2
    shoff = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
    entsize, count, names = struct.unpack_from('<HHH', data, 58 if wide else 46)
    fmt = '<IIQQQQIIQQ' if wide else '<10I'
    sections = [struct.unpack_from(fmt, data, shoff + i * entsize) for i in range(count)]
    strings = sections[names]
    strings = data[strings[4]:strings[4] + strings[5]]
    def cstr(blob, off):
        return blob[off:blob.index(b'\0', off)].decode()
    named = {cstr(strings, s[0]): data[s[4]:s[4] + s[5]] for s in sections}
    symbols = {}
    for s in sections:
        if s[1] != 2:
            continue
        names = sections[s[6]]
        names = data[names[4]:names[4] + names[5]]
        for at in range(s[4], s[4] + s[5], s[9]):
            if wide:
                name, info, other, ndx, value, size = struct.unpack_from('<IBBHQQ', data, at)
            else:
                name, value, size, info, other, ndx = struct.unpack_from('<IIIBBH', data, at)
            if name and 0 < ndx < len(sections):
                target = sections[ndx]
                off = target[4] + value - target[3]
                symbols[cstr(names, name)] = (value, data[off:off + max(size, 32)])
    return named, symbols


def pe(path):
    data = path.read_bytes()
    start = struct.unpack_from('<I', data, 0x3c)[0]
    count, optsize = struct.unpack_from('<H12xH', data, start + 6)
    opt = start + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    directory = opt + (112 if magic == 0x20b else 96)
    sections = []
    for i in range(count):
        at = opt + optsize + 40 * i
        name, size, rva, rawsize, offset = struct.unpack_from('<8sIIII', data, at)
        chars = struct.unpack_from('<I', data, at + 36)[0]
        sections.append((name.rstrip(b'\0').decode(), rva, size, offset, rawsize, chars))
    def at_rva(rva):
        s = next(s for s in sections if s[1] <= rva < s[1] + max(s[2], s[4]))
        return s, s[3] + rva - s[1]
    def imports():
        rva = struct.unpack_from('<I', data, directory + 8)[0]
        if not rva:
            return []
        _, at = at_rva(rva)
        names = []
        while any(data[at:at + 20]):
            name = struct.unpack_from('<I', data, at + 12)[0]
            _, off = at_rva(name)
            names.append(data[off:data.index(b'\0', off)].decode())
            at += 20
        return names
    return data, sections, at_rva, imports(), directory


def macho(path):
    data = path.read_bytes()
    ncmds = struct.unpack_from('<I', data, 16)[0]
    at, sections, dic, symbols = 32, [], [], []
    symtab = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', data, at)
        if cmd == 0x19:
            for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                p = at + 72 + i * 80
                sect, seg, addr, length, off = struct.unpack_from('<16s16sQQI', data, p)
                sections.append((seg.rstrip(b'\0').decode(), sect.rstrip(b'\0').decode(), addr, length, off))
        elif cmd == 0x29:
            off, length = struct.unpack_from('<II', data, at + 8)
            dic = [struct.unpack_from('<IHH', data, p) for p in range(off, off + length, 8)]
        elif cmd == 2:
            symtab = struct.unpack_from('<IIII', data, at + 8)
        at += size
    if symtab:
        off, count, strings, length = symtab
        for i in range(count):
            name, kind, sect, desc, value = struct.unpack_from('<IBBHQ', data, off + i * 16)
            n = strings + name
            symbols.append((data[n:data.index(b'\0', n)].decode(), kind, desc, value))
    return sections, dic, symbols


class Audit:
    def __init__(self, args):
        self.args, self.rows = args, []
        self.out = args.out.resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        self.tools = {}
        for flavor in ['ld', 'ld.lld', 'ld64.lld', 'lld-link']:
            path = self.out / flavor
            path.unlink(missing_ok=True)
            path.symlink_to(args.bald.resolve())
            self.tools[flavor] = path

    def case(self, issue, function):
        try:
            function()
            self.rows.append({'finding': issue, 'status': 'pass'})
            print(issue, 'PASS', flush=True)
        except Exception as error:
            self.rows.append({'finding': issue, 'status': 'fail', 'error': str(error)})
            print(issue, 'FAIL:', error, flush=True)

    def compile(self, name, source, target='x86_64-linux-gnu', extra=()):
        src = self.out / (name + ('.c' if '-x' in extra else '.s'))
        src.write_text(source)
        obj = self.out / (name + '.o')
        run(['clang', '--target=' + target, *extra, '-c', src, '-o', obj])
        return obj

    def link(self, flavor, objects, flags=(), name='image', reference=False, cache='0'):
        output = self.out / name
        tool = (Path('/usr/bin/ld') if flavor == 'ld' else Path(reference_lld(flavor))) if reference else self.tools[flavor]
        run([tool, *flags, '-o', output, *objects], env={**os.environ, 'BALD_CACHE': str(cache)})
        return output

    def ranges(self):
        obj = self.compile('narrow', '.globl _start\n_start: ret\n.data\n.byte X8\n.word X16\n', 'i386-linux-gnu')
        for value, symbol in [(-256, 'X8'), (-129, 'X8'), (-65536, 'X16'), (-32769, 'X16')]:
            for flavor, expected in [('ld', True), ('ld.lld', False)]:
                flags = ['-m', 'elf_i386', '--defsym', 'X8=0', '--defsym', 'X16=0', '--defsym', f'{symbol}={value}']
                for reference in [True, False]:
                    tool = '/usr/bin/ld' if reference and flavor == 'ld' else reference_lld(flavor) if reference else self.tools[flavor]
                    image = self.out / 'narrow.exe'
                    result = run([tool, *flags, '-o', image, obj], ok=False)
                    assert (result.returncode == 0) == expected, (flavor, value, result.stderr)
                    if expected:
                        offset = 0 if symbol == 'X8' else 1
                        width = 1 if symbol == 'X8' else 2
                        assert elf(image)[0]['.data'][offset:offset + width] == (value % (1 << width * 8)).to_bytes(width, 'little')

    def size32(self):
        for name, size, addend, gnu, lld in [('large', 0x90000000, 0, True, False), ('negative', 4, -20, False, True)]:
            obj = self.compile(name, f'.globl _start\n_start: ret\n.data\n.long item@SIZE{addend:+}\n.globl item\nitem: .long 0\n.size item,{size}\n')
            for flavor, expected in [('ld', gnu), ('ld.lld', lld)]:
                for reference in [True, False]:
                    tool = '/usr/bin/ld' if reference and flavor == 'ld' else reference_lld(flavor) if reference else self.tools[flavor]
                    image = self.out / 'size.exe'
                    result = run([tool, '-o', image, obj], ok=False)
                    assert (result.returncode == 0) == expected, (name, flavor, result.stderr)
                    if expected:
                        assert elf(image)[0]['.data'][:4] == ((size + addend) & 0xffffffff).to_bytes(4, 'little')

    def endbr(self, ifunc=False):
        property_note = '.section .note.gnu.property,"a"\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xc0000002,4,1,0\n.text\n'
        source = ('.globl _start\n_start: endbr64; call foo; ret\n.globl foo\n.type foo,@gnu_indirect_function\n.set foo,resolver\n.type resolver,@function\nresolver: endbr64; lea impl(%rip),%rax; ret\nimpl: endbr64; ret\n' if ifunc else
                  '.globl _start,f1,f2,f3\n_start: endbr64; call f1; lea f2@PLT(%rip),%rax; call *%rax; ret\ntab: .long f3@PLT-tab\n.type f1,@function\nf1: endbr64; ret\n.type f2,@function\nf2: endbr64; ret\n.type f3,@function\nf3: endbr64; ret\n')
        obj = self.compile('ifunc' if ifunc else 'endbr', property_note + source)
        for flavor in ['ld', 'ld.lld']:
            flags = ['-z', 'ibt' if flavor == 'ld' else 'force-ibt', '-z', 'rewrite-endbr']
            image = self.link(flavor, [obj], flags, name='endbr-' + flavor, cache=self.out / ('endbr-' + flavor + '.cache'))
            symbols = elf(image)[1]
            for name in (['resolver'] if ifunc else ['f2', 'f3']):
                assert symbols[name][1][:4] == bytes.fromhex('f30f1efa'), (name, symbols[name])
            if not ifunc:
                if flavor == 'ld':
                    assert symbols['f1'][1][:4] != bytes.fromhex('f30f1efa')
                else:
                    # Pinned LLD23 ignores -z rewrite-endbr and retains every pad.
                    reference = self.link(flavor, [obj], flags, name='endbr-reference', reference=True)
                    reference_symbols = elf(reference)[1]
                    assert {name: symbols[name][1][:4] for name in ['f1', 'f2', 'f3']} == {
                        name: reference_symbols[name][1][:4] for name in ['f1', 'f2', 'f3']}
                    assert symbols['f1'][1][:4] == bytes.fromhex('f30f1efa')
            # Exercise retained proofs across both layout and reference-class edits.
            image = self.link(flavor, [obj], [*flags, '-Ttext=0x500000'], name='endbr-' + flavor,
                              cache=self.out / ('endbr-' + flavor + '.cache'))
            fresh = self.link(flavor, [obj], [*flags, '-Ttext=0x500000'], name='endbr-fresh-' + flavor)
            assert elf(image)[1] == elf(fresh)[1]
            if not ifunc:
                changed = source.replace('call f1;', 'lea f1@PLT(%rip),%rdx; call *%rdx;')
                self.compile('endbr', property_note + changed)
                image = self.link(flavor, [obj], flags, name='endbr-' + flavor,
                                  cache=self.out / ('endbr-' + flavor + '.cache'))
                assert elf(image)[1]['f1'][1][:4] == bytes.fromhex('f30f1efa')
                fresh = self.link(flavor, [obj], flags, name='endbr-fresh-' + flavor)
                assert elf(image)[1] == elf(fresh)[1]
                self.compile('endbr', property_note + source)

    def ibt32(self):
        lib = self.compile('regparm-lib', '.text\n.globl f\n.type f,@function\nf: endbr32; mov %ecx,%eax; ret\n', 'i386-linux-gnu')
        dso = self.link('ld', [lib], ['-m', 'elf_i386', '-shared'], 'regparm.so', reference=True)
        source = '.text\n.globl _start\n_start:\nmov $37,%ecx\ncall f@PLT\ncmp $37,%eax\njne bad\nmov $53,%ecx\ncall f@PLT\ncmp $53,%eax\njne bad\nxor %ebx,%ebx\njmp done\nbad: mov $1,%ebx\ndone: mov $1,%eax\nint $0x80\n'
        obj = self.compile('regparm-main', source, 'i386-linux-gnu')
        loader = next((p for p in [Path(os.environ.get('BALD_I386_LOADER', '/lib/ld-linux.so.2')), Path('/lib32/ld-linux.so.2')] if p.exists()), None)
        assert loader, '32-bit glibc loader required for the regparm runtime regression'
        for flavor in ['ld', 'ld.lld']:
            for reference in [True, False]:
                # LLD 23 warns that -z ibt is unknown; GNU supplies the IBT reference.
                if reference and flavor == 'ld.lld':
                    continue
                image = self.link(flavor, [obj, dso], ['-m', 'elf_i386', '-z', 'ibt' if flavor == 'ld' else 'force-ibt', '--dynamic-linker', loader, '-rpath', self.out], f'regparm-{flavor}-{reference}', reference)
                for now in [False, True]:
                    environment = dict(os.environ)
                    if now:
                        environment['LD_BIND_NOW'] = '1'
                    try:
                        result = run([image], env=environment)
                    except OSError as error:
                        if error.errno != errno.ENOEXEC:
                            raise
                        qemu = shutil.which('qemu-i386-static') or shutil.which('qemu-i386')
                        assert qemu, 'qemu-i386 required when the host cannot execute i386 ELF'
                        result = run([qemu, image], env=environment)
                    assert result.returncode == 0

    def macho_partial(self, kind):
        flags = ['-arch', 'x86_64', '-platform_version', 'macos', '13', '13']
        if kind == 'dic':
            objects = [self.compile('dic-' + str(i), f'.text\n.globl _f{i}\n_f{i}: ret\n.data_region jt32\n.long {123 + i}\n.end_data_region\n.subsections_via_symbols\n', 'x86_64-apple-macos13') for i in range(2)]
        elif kind == 'weak':
            objects = [self.compile('weak-' + str(i), f'.text\n.globl _f{i}\n_f{i}: ret\n.data\n.globl _hidden\n.private_extern _hidden\n.weak_definition _hidden\n_hidden: .long 42\n.subsections_via_symbols\n', 'x86_64-apple-macos13') for i in range(2)]
        else:
            objects = [self.compile('debug-' + str(i), f'int debug_{i}(int x) {{ return x + {i}; }}\n', 'x86_64-apple-macos13', ['-x', 'c', '-g', '-gdwarf-4']) for i in range(2)]
        partial = self.link('ld64.lld', objects if kind != 'weak' else objects[:1], [*flags, '-r'], 'partial-' + kind + '.o')
        sections, dic, symbols = macho(partial)
        if kind == 'dic':
            assert len(dic) == 2, dic
            data = partial.read_bytes()
            for (address, length, _), expected in zip(dic, [123, 124]):
                section = next(s for s in sections if s[2] <= address < s[2] + s[3])
                off = section[4] + address - section[2]
                assert length == 4 and data[off:off + 4] == struct.pack('<I', expected)
            for reference in [True, False]:
                image = self.link('ld64.lld', [partial], [*flags, '-dylib', '-undefined', 'dynamic_lookup', '-no_uuid', '-no_adhoc_codesign'], 'dic-final-' + str(reference), reference)
                assert len(macho(image)[1]) == 2
        elif kind == 'weak':
            sym = next(s for s in symbols if s[0] == '_hidden')
            assert sym[1] & 0x11 == 0x11 and sym[2] & 0x80, sym
            for reference in [True, False]:
                image = self.link('ld64.lld', [partial, objects[1]], [*flags, '-dylib', '-undefined', 'dynamic_lookup', '-no_adhoc_codesign'], 'weak-final-' + str(reference), reference)
                assert len([s for s in macho(image)[2] if s[0] == '_hidden']) == 1
        else:
            assert len([s for s in sections if s[0] == '__DWARF']) >= 3
            assert {s[0] for s in symbols if s[1] == 0x66} == set(map(str, objects)), 'partial must preserve debug-map owners'
            run(['llvm-dwarfdump', '--verify', partial])
            text = run(['llvm-dwarfdump', '--debug-info', partial]).stdout
            assert b'debug_0' in text and b'debug_1' in text
            for reference in [True, False]:
                image = self.link('ld64.lld', [partial], [*flags, '-dylib', '-undefined', 'dynamic_lookup', '-no_adhoc_codesign'], 'debug-final-' + str(reference), reference)
                oso = [s[0] for s in macho(image)[2] if s[1] == 0x66]
                # LLD wraps the partial's DWARF; Bald retains the original owners.
                expected = {str(partial)} if reference else set(map(str, objects))
                assert set(oso) == expected, oso
                bundle = self.out / ('debug-' + str(reference) + '.dSYM')
                run(['dsymutil', image, '-o', bundle])
                dump = run(['llvm-dwarfdump', '--debug-info', bundle]).stdout
                assert b'debug_0' in dump and b'debug_1' in dump

    def pe_thunks(self):
        obj = self.compile('arm64-range', '.text\n.globl main\nmain: bl far\nret\n.section .big,"bw"\n.space 0x9000000\n.section .far,"xr"\nfar: ret\nbl main\n', 'aarch64-windows-msvc')
        for reference in [True, False]:
            tool = reference_lld('lld-link') if reference else self.tools['lld-link']
            image = self.out / ('range-' + str(reference) + '.exe')
            run([tool, '/nodefaultlib', '/subsystem:console', '/entry:main', '/out:' + str(image), obj])
            data, sections, at_rva, _, _ = pe(image)
            for name, insn_offset in [('.text', 0), ('.far', 4)]:
                section = next(s for s in sections if s[0] == name)
                insn = struct.unpack_from('<I', data, section[3] + insn_offset)[0]
                displacement = insn & 0x3ffffff
                if displacement & 0x2000000:
                    displacement -= 0x4000000
                dest = section[1] + insn_offset + displacement * 4
                assert at_rva(dest)[0][0] == name, (name, hex(dest))
                # Range-extension stubs use ADRP+ADD+BR or LDR+BR; a bare
                # input function only has RET, so this must be a local island.
                assert dest != section[1] + insn_offset

    def pe_fixture(self):
        obj = self.compile('pe-functions', '.text\n.globl xfunc,yfunc,main\nxfunc: ret\nyfunc: ret\nmain: ret\n', 'x86_64-windows-msvc')
        libraries = []
        for index, (dll, function) in enumerate([('ydll.dll', 'yfunc'), ('xdll.dll', 'xfunc')]):
            definition = self.out / f'library-{index}.def'
            definition.write_text(f'LIBRARY {dll}\nEXPORTS\n{function}\n')
            library = self.out / f'library-{index}.lib'
            run([reference_lld('lld-link'), '/dll', '/noentry', '/nodefaultlib', '/def:' + str(definition), '/out:' + str(self.out / dll), '/implib:' + str(library), obj])
            libraries.append(library)
        caller = self.compile('pe-caller', '.text\n.globl main\nmain: call xfunc\ncall yfunc\nret\n.section .xdata,"dr"\n.long 123\n.bss\n.space 32\n', 'x86_64-windows-msvc')
        return caller, libraries

    def pe_imports(self):
        caller, libraries = self.pe_fixture()
        for mixed in [False, True]:
            if mixed:
                definition = self.out / 'case.def'
                definition.write_text('EXPORTS\nyfunc\n')
                obj = self.compile('case-func', '.text\n.globl yfunc\nyfunc: ret\n', 'x86_64-windows-msvc')
                run([reference_lld('lld-link'), '/dll', '/noentry', '/nodefaultlib', '/def:' + str(definition), '/out:' + str(self.out / 'XDLL.dll'), '/implib:' + str(libraries[0]), obj])
            for reference in [True, False]:
                tool = reference_lld('lld-link') if reference else self.tools['lld-link']
                image = self.out / f'imports-{mixed}-{reference}.exe'
                run([tool, '/nodefaultlib', '/subsystem:console', '/entry:main', '/out:' + str(image), caller, *libraries])
                names = [n.lower() for n in pe(image)[3]]
                assert names == (['xdll.dll'] if mixed else ['ydll.dll', 'xdll.dll']), names

    def pe_map(self):
        obj = self.compile('map', '.text\n.globl zeta\nzeta: ret\n', 'x86_64-windows-msvc')
        definition = self.out / 'exports.def'
        definition.write_text('EXPORTS\nzeta @5\nfwd=other.dll.func @24\nfwd2=other.#7 @25\n')
        for reference in [True, False]:
            tool = reference_lld('lld-link') if reference else self.tools['lld-link']
            output = self.out / ('map-' + str(reference))
            run([tool, '/dll', '/noentry', '/nodefaultlib', '/def:' + str(definition), '/out:' + str(output) + '.dll', '/map:' + str(output) + '.map', '/mapinfo:exports', obj])
            text = Path(str(output) + '.map').read_text()
            exports = text.split(' Exports')[-1]
            assert '24    fwd' in exports and '25    fwd2' in exports, exports
            assert 'other.dll' not in exports and 'exported name:' not in exports, exports

    def pe_merges(self):
        caller, libraries = self.pe_fixture()
        for merge in ['', '/merge:.rdata=CONST', '/merge:.idata=CUSTOM']:
            for reference in [True, False]:
                tool = reference_lld('lld-link') if reference else self.tools['lld-link']
                image = self.out / f'merge-{len(merge)}-{reference}.exe'
                run([tool, '/nodefaultlib', '/subsystem:console', '/entry:main', '/out:' + str(image), *([merge] if merge else []), caller, *libraries])
                data, sections, at_rva, _, directory = pe(image)
                idata = struct.unpack_from('<I', data, directory + 8)[0]
                section = at_rva(idata)[0]
                expected = 'CUSTOM' if merge.endswith('CUSTOM') else 'CONST' if merge else '.rdata'
                assert section[0] == expected, sections
                if expected != 'CUSTOM':
                    assert not section[5] & 0x80000000, section
                assert not any(s[0] in ['.bss', '.xdata'] for s in sections), sections

    def pe_merge_frontends(self):
        self.pe_merges()
        self.pe_mingw_merges()

    def pe_mingw_merges(self):
        caller, libraries = self.pe_fixture()
        markers = {'.ctors': 0x11223344, '.dtors': 0x22334455, '.CRT': 0x33445566}
        ctor = self.compile('mingw-constructors', ''.join(
            f'.section {name},"dw"\n.quad {value}\n' for name, value in markers.items()),
            'x86_64-windows-msvc')
        frontends = [
            ('lld-link-mingw', 'lld-link', ['-lldmingw', '/nodefaultlib', '/subsystem:console', '/entry:main']),
            ('ld.lld-mingw', 'ld.lld', ['-m', 'i386pep', '--subsystem', 'console', '-e', 'main']),
            ('gnu-pe', 'ld', ['-m', 'i386pep', '--subsystem', 'console', '-e', 'main']),
        ]
        for frontend, flavor, options in frontends:
            for priority in [False, True] if flavor != 'ld' else [False]:
                shapes = []
                for reference in [True, False]:
                    tool = (Path(shutil.which('x86_64-w64-mingw32-ld') or 'x86_64-w64-mingw32-ld') if flavor == 'ld' else reference_lld(flavor)) if reference else self.tools[flavor]
                    image = self.out / f'mingw-{frontend}-{priority}-{reference}.exe'
                    output = ['/out:' + str(image)] if flavor == 'lld-link' else ['-o', image]
                    rules = ['/merge:.CRT=USER', '/merge:.ctors=USER', '/merge:.rdata=CONST'] if priority else []
                    if flavor != 'lld-link':
                        rules = ['--Xlink=' + rule for rule in rules]
                    run([tool, *options, *rules, *output, caller, *libraries, ctor])
                    data, sections, at_rva, _, directory = pe(image)
                    idata = struct.unpack_from('<I', data, directory + 8)[0]
                    host = at_rva(idata)[0]
                    if flavor != 'ld':
                        assert host[0] == ('CONST' if priority else '.rdata'), sections
                        assert not host[5] & 0x80000000, host
                        assert not any(s[0] in ['.bss', '.xdata'] for s in sections), sections
                    hosts = {}
                    for name, value in markers.items():
                        marker = struct.pack('<Q', value)
                        section = next(s for s in sections if marker in data[s[3]:s[3] + s[4]])
                        hosts[name] = section[0]
                        if flavor != 'ld':
                            assert section[0] == ('USER' if priority and name in ['.ctors', '.CRT'] else 'CONST' if priority else '.rdata'), (name, section)
                    if flavor == 'ld':
                        # GNU's script uses .idata; compare permissions with the
                        # installed GNU reference below.
                        assert host[0] == '.idata', host
                        shapes.append((host[0], bool(host[5] & 0x80000000)))
                    else:
                        shapes.append((host[0], bool(host[5] & 0x80000000), hosts))
                assert shapes[0] == shapes[1], (frontend, priority, shapes)

    def all(self):
        groups = {
            'elf': [('F440', self.ranges), ('F441', self.size32), ('F442', self.endbr), ('F443', self.ibt32), ('F444', lambda: self.endbr(True))],
            'macho': [('F445', lambda: self.macho_partial('dic')), ('F446', lambda: self.macho_partial('weak')), ('F447', lambda: self.macho_partial('debug'))],
            'pe': [('F448', self.pe_thunks), ('F449', self.pe_imports), ('F450', self.pe_map), ('F451', self.pe_merge_frontends)],
        }
        for format_, cases in groups.items():
            if self.args.format in ['all', format_]:
                for issue, function in cases:
                    self.case(issue, function)
        (self.out / 'report.json').write_text(json.dumps(self.rows, indent=2) + '\n')
        return all(row['status'] == 'pass' for row in self.rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--format', choices=['all', 'elf', 'macho', 'pe'], default='all')
    args = parser.parse_args()
    raise SystemExit(0 if Audit(args).all() else 1)


if __name__ == '__main__':
    main()
