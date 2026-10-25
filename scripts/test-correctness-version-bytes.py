#!/usr/bin/env python3
"""F287 byte symbol/version identities through full ELF links and file edits."""
import argparse
import sys
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


def checked(command, expected=0):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=180)
    assert result.returncode == expected, (command, result.returncode, result.stderr)
    return result


def metadata(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count = struct.unpack_from('<HH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    def string(table, at):
        return table[at:table.index(0, at)]
    exports, versions = {}, {}
    for index, section in enumerate(sections):
        if section[1] != 11:
            continue
        strings = sections[section[6]]
        table = data[strings[4]:strings[4] + strings[5]]
        versym = next((s for s in sections if s[1] == 0x6fffffff and s[6] == index), None)
        for i, at in enumerate(range(section[4], section[4] + section[5], section[9])):
            name_at, info, _, shndx = struct.unpack_from('<IBBH', data, at)
            if shndx and info >> 4 in [1, 2]:
                name = string(table, name_at)
                exports[name] = struct.unpack_from('<H', data, versym[4] + i * 2)[0] if versym else 1
    for section in sections:
        if section[1] != 0x6ffffffd:
            continue
        strings = sections[section[6]]
        table = data[strings[4]:strings[4] + strings[5]]
        at = section[4]
        while at < section[4] + section[5]:
            _, _, ndx, count, _, auxiliary, following = struct.unpack_from('<HHHHIII', data, at)
            names = []
            aux = at + auxiliary
            for _ in range(count):
                name, following_aux = struct.unpack_from('<II', data, aux)
                names.append(string(table, name))
                aux += following_aux
            versions[names[0]] = (ndx, names[1:])
            if not following:
                break
            at += following
    return exports, versions


def shared_runtime(image, name, value):
    # A separate loader process avoids dlopen's cache when an output is edited.
    code = """import ctypes,sys
image = ctypes.CDLL(sys.argv[1])
loader = ctypes.CDLL(None)
loader.dlsym.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
loader.dlsym.restype = ctypes.c_void_p
address = loader.dlsym(image._handle, bytes.fromhex(sys.argv[2]))
assert address
assert ctypes.CFUNCTYPE(ctypes.c_int)(address)() == int(sys.argv[3])
"""
    checked([sys.executable, '-c', code, image.resolve(), name.hex(), value])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--work-dir', type=Path)
    args = parser.parse_args()
    root = args.work_dir or Path(tempfile.mkdtemp(prefix='bald-version-bytes-'))
    root.mkdir(parents=True, exist_ok=True)
    references = [('gnu', 'ld'), ('lld', reference_lld('ld.lld'))]
    drivers = {}
    if args.bald:
        for frontend, filename in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            driver = root / 'candidate-drivers' / filename
            driver.parent.mkdir(parents=True, exist_ok=True)
            driver.unlink(missing_ok=True)
            driver.symlink_to(args.bald.resolve())
            drivers[frontend] = driver
    names = [b'\xffchosen', b'chosen\xff', b'\xc3chosen', b'chosen\xc3', b'chosen', 'chosené'.encode()]
    rows = []
    for frontend, linker in references:
        for option in ['version-script', 'dynamic-list', 'export-dynamic-symbol-list']:
            for i, name in enumerate(names):
                modes = ['literal', 'glob'] if i < 4 and frontend == 'lld' else ['literal']
                for mode in modes:
                    d = root / f'{frontend}-{option}-{i}-{mode}'
                    d.mkdir(exist_ok=True)
                    other = b'other'
                    decoy = name.decode('utf8', 'replace').encode()
                    defined = list(dict.fromkeys([name, other, decoy]))
                    source = b''.join(b'.text\n.globl "' + n + b'"\n.type "' + n + b'",@function\n"' + n + b'": mov $' + (b'11' if n == name else b'22') + b',%eax; ret\n' for n in defined)
                    source += b'.globl _start\n_start: call "' + name + b'"; mov %eax,%edi; mov $60,%eax; syscall\n.section .note.GNU-stack,"",@progbits\n'
                    (d / 'input.s').write_bytes(source)
                    checked(['clang', '-c', d / 'input.s', '-o', d / 'input.o'])
                    version = b'\"VER_\xff\"' if frontend == 'lld' else b'VER'
                    child = b'\"CHILD_\xc3\"' if frontend == 'lld' else b'CHILD'
                    def content(selected):
                        pattern = selected + (b'*' if mode == 'glob' else b'')
                        token = b'"' + pattern + b'"'
                        if option == 'version-script':
                            return version + b' { global: ' + token + b'; local: *; }; ' + child + b' {} ' + version + b';\n'
                        return b'{ ' + token + b'; };\n'
                    auxiliary = d / 'list'
                    flags = ['-shared'] if option == 'version-script' else ['-pie', '-e', '_start', '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
                    reference = d / 'reference.elf'
                    candidate = d / 'candidate.elf'
                    def link(binary, image, bald=False):
                        return [drivers[frontend] if bald else binary, *flags, '--' + option + '=' + str(auxiliary), d / 'input.o', '-o', image]
                    for edit, selected in enumerate([name, other, name]):
                        auxiliary.write_bytes(content(selected))
                        checked(link(linker, reference))
                        expected, defs = metadata(reference)
                        assert selected in expected and (other if selected == name else name) not in expected
                        if decoy != name and selected == name:
                            assert decoy not in expected
                        if option == 'version-script':
                            assert version in defs and child in defs
                            assert expected[selected] == defs[version][0]
                            assert defs[child][1] == ([version] if frontend == 'gnu' else [])
                        if args.bald:
                            checked(link(args.bald, candidate, True))
                            actual, actual_defs = metadata(candidate)
                            assert selected in actual and (other if selected == name else name) not in actual
                            if decoy != name and selected == name:
                                assert decoy not in actual
                            if option == 'version-script':
                                assert actual[selected] == actual_defs[version][0]
                                assert actual_defs[child][1] == defs[child][1]
                            original = candidate.read_bytes()
                            checked(link(args.bald, candidate, True))
                            assert candidate.read_bytes() == original
                            if option != 'version-script':
                                checked([candidate], expected=11)
                            else:
                                shared_runtime(candidate, selected, 11 if selected == name else 22)
                        if option != 'version-script':
                            checked([reference], expected=11)
                        else:
                            shared_runtime(reference, selected, 11 if selected == name else 22)
                    rows.append(dict(frontend=frontend, option=option, name_hex=name.hex(), mode=mode))
    print(json.dumps(dict(cases=len(rows), profile_edits_per_case=3, candidate=bool(args.bald), work_dir=str(root))))


if __name__ == '__main__':
    main()
