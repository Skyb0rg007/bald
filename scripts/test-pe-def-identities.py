#!/usr/bin/env python3
"""F28: preserve DEF delimiter and byte identities through DLLs and consumers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import shutil
import tempfile
from reference_lld import reference_lld
import importlib.util

spec = importlib.util.spec_from_file_location('def_eof', Path(__file__).with_name('test-pe-def-eof.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
pe = module.pe


def replace_symbol(template, old, new):
    data = bytearray(template)
    symbols, count = struct.unpack_from('<II', data, 8)
    strings = symbols + count * 18
    added = len(data) - strings
    found = 0
    for i in range(count):
        at = symbols + i * 18
        zero, index = struct.unpack_from('<II', data, at)
        name = data[strings + index:data.index(0, strings + index)] if zero == 0 else data[at:at + 8].split(b'\0')[0]
        if name == old:
            struct.pack_into('<II', data, at, 0, added)
            found += 1
    assert found == 1, (old, found)
    data.extend(new + b'\0')
    struct.pack_into('<I', data, strings, len(data) - strings)
    return data


def without_archive_dates(data):
    """BFD stamps archive headers with wall time even with PE timestamps off."""
    data = bytearray(data)
    assert data[:8] == b'!<arch>\n'
    at = 8
    while at < len(data):
        assert data[at + 58:at + 60] == b'`\n'
        size = int(data[at + 48:at + 58])
        data[at + 16:at + 28] = b' ' * 12
        at += 60 + size + size % 2
    assert at == len(data)
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--frontend', choices=['lld', 'gnu', 'both'], default='both')
    args = parser.parse_args()
    candidate = str(args.binary.resolve())
    llvm_lib = Path(subprocess.check_output([os.environ.get('LLVM_CONFIG', 'llvm-config'), '--libdir'], text=True).strip()) / 'libLTO.so'
    cases = []
    with tempfile.TemporaryDirectory(prefix='def-identities-') as directory:
        work = Path(directory)
        def run(binary, flags, cache='0', accepted=True):
            command = [binary, *(['--no-fork'] if binary == candidate else []), *(['--lto-library', str(llvm_lib)] if binary == candidate and route in ('full-lto', 'thin-lto') else []), *(['/machine:' + {'x64': 'x64', 'i386': 'x86', 'arm64': 'arm64'}[arch]] if frontend == 'lld' else []), *(['/safeseh:no'] if arch == 'i386' and frontend == 'lld' else []), *map(str, flags)]
            result = subprocess.run(command, capture_output=True, timeout=120,
                                    env=dict(os.environ, BALD_CACHE=cache, RAYON_NUM_THREADS='1'))
            assert (result.returncode == 0) == accepted, (frontend, arch, label, command, result.stderr)
            return result
        def library_bytes(binary):
            data = (work / 'x.lib').read_bytes()
            # Candidate libraries must remain byte-identical without masking.
            return without_archive_dates(data) if frontend == 'gnu' and binary != candidate else data
        for frontend in (['lld', 'gnu'] if args.frontend == 'both' else [args.frontend]):
            reference = reference_lld('lld-link') if frontend == 'lld' else shutil.which('ld')
            for arch, triple, prefix in [('x64', 'x86_64', b''), ('i386', 'i686', b'_'), ('arm64', 'aarch64', b'')]:
                if frontend == 'gnu' and arch == 'arm64':
                    continue
                source = work / 'template.s'
                body = 'mov w0, #11\nret' if arch == 'arm64' else 'mov $11, %eax\nret'
                source.write_text('.text\n.globl implfunc\nimplfunc:\n' + body + '\n')
                subprocess.run(['clang', '--target=' + triple + '-pc-windows-msvc', '-c', str(source), '-o', str(work / 'template.obj')], check=True)
                template = (work / 'template.obj').read_bytes()
                source.write_text('.text\n.globl ' + prefix.decode() + 'mainCRTStartup\n' + prefix.decode() + 'mainCRTStartup: ret\n.data\n' + ('.long' if arch == 'i386' else '.quad') + ' __imp_lookup\n')
                subprocess.run(['clang', '--target=' + triple + '-pc-windows-msvc', '-c', str(source), '-o', str(work / 'consumer-template.obj')], check=True)
                consumer_template = (work / 'consumer-template.obj').read_bytes()
                # label, public name, target name, DLL import identity, quoted public, comment, EXPORTAS
                variants = [
                    ('ascii', b'public', b'foo', b'identity.dll', True, b'', None),
                    ('comma-public', b'a,b', b'foo', b'identity.dll', True, b'', None),
                    ('equal-public', b'a=b', b'foo', b'identity.dll', True, b'', None),
                    ('both-public', b'a,b=c', b'foo', b'identity.dll', True, b'', None),
                    ('comma-target', b'public', b'a,b', b'identity.dll', True, b'', None),
                    ('equal-target', b'public', b'a=b', b'identity.dll', True, b'', None),
                    ('invalid-public-ff', b'a\xffb', b'foo', b'identity.dll', True, b'', None),
                    ('invalid-public-80', b'a\x80b', b'foo', b'identity.dll', False, b'', None),
                    ('invalid-target', b'public', b'a\xffb', b'identity.dll', True, b'', None),
                    ('invalid-module', b'public', b'foo', b'x\xff.dll', True, b'', None),
                    ('invalid-module-long', b'public', b'foo', b'long-import-library-name-\xff.dll', True, b'', None),
                    ('invalid-public-long', b'long-public-identifier-\xff-name', b'foo', b'identity.dll', True, b'', None),
                    ('invalid-target-long', b'public', b'long-native-target-\xff-name', b'identity.dll', True, b'', None),
                    ('invalid-comment', b'public', b'foo', b'identity.dll', True, b'; ignored \xff\n', None),
                    ('unicode', 'a\u00a0b'.encode(), b'foo', b'identity.dll', True, b'', None),
                    ('replacement-char', 'a\ufffdb'.encode(), b'foo', b'identity.dll', True, b'', None),
                    ('exportas-delimiters', b'public', b'foo', b'identity.dll', True, b'', b'a,b=c'),
                    ('exportas-bytes', b'public', b'foo', b'identity.dll', True, b'', b'a\xffb'),
                ]
                if arch == 'i386':
                    variants.append(('invalid-decorated-target', b'public', b'a\xffb', b'identity.dll', True, b'', None))
                routed = [(*v, 'loose') for v in variants]
                for mode in ['archive', 'thin']:
                    routed.extend((*v, mode) for v in variants if v[0] in ('comma-public', 'invalid-target', 'invalid-public-ff', 'invalid-decorated-target', 'invalid-public-long', 'invalid-target-long') and not (frontend == 'gnu' and v[0] == 'invalid-decorated-target'))
                for mode in (['full-lto', 'thin-lto'] if frontend == 'lld' else []):
                    routed.extend((*v, mode) for v in variants if v[0] in ('comma-public', 'invalid-public-ff'))
                for label, public, target, module, quoted, comment, renamed, route in routed:
                    if frontend == 'gnu' and renamed:
                        continue
                    (work / 'x.obj').write_bytes(replace_symbol(template, b'implfunc', prefix + target + (b'@4' if label == 'invalid-decorated-target' else b'')))
                    input_file = work / 'x.obj'
                    if route in ('archive', 'thin'):
                        input_file = work / 'provider.a'
                        input_file.unlink(missing_ok=True)
                        subprocess.run(['llvm-ar', 'rcsT' if route == 'thin' else 'rcs', str(input_file), str(work / 'x.obj')], check=True)
                    elif route in ('full-lto', 'thin-lto'):
                        (work / 'lto.c').write_text('int foo(void) { return 11; }\n')
                        subprocess.run(['clang', '--target=' + triple + '-pc-windows-msvc', '-O2', '-flto=' + ('full' if route == 'full-lto' else 'thin'), '-c', str(work / 'lto.c'), '-o', str(input_file)], check=True)
                    (work / 'consumer.obj').write_bytes(replace_symbol(consumer_template, b'__imp_lookup', b'__imp_' + prefix + public + (b'@4' if label == 'invalid-decorated-target' and frontend == 'lld' else b'')))
                    definition = b'LIBRARY "' + module + b'"\nEXPORTS\n' + (b'"' + public + b'"' if quoted else public) + b'="' + target + b'" @17' + (b' EXPORTAS "' + renamed + b'"' if renamed else b'') + b'\n' + comment
                    (work / 'x.def').write_bytes(definition)
                    expected = renamed or public
                    for binary in [reference, candidate]:
                        previous = None
                        for repeat in range(3):
                            cache = '0' if repeat == 0 else str(work / ('cache-' + arch))
                            dll_flags = ['/dll', '/noentry', '/nodefaultlib', '/timestamp:0', '/out:' + str(work / 'x.dll'), '/implib:' + str(work / 'x.lib'), '/def:' + str(work / 'x.def'), input_file] if frontend == 'lld' else ['-m', 'i386pe' if arch == 'i386' else 'i386pep', '--shared', '--entry=0', '--no-insert-timestamp', '--out-implib=' + str(work / 'x.lib'), '-o', work / 'x.dll', work / 'x.def', input_file]
                            accepted = not (frontend == 'gnu' and label == 'invalid-public-80')
                            run(binary, dll_flags, cache, accepted=accepted)
                            if not accepted:
                                continue
                            data, opt, offset, string = pe(work / 'x.dll')
                            directory_rva = opt + (96 if arch == 'i386' else 112)
                            exports = offset(struct.unpack_from('<I', data, directory_rva)[0])
                            assert struct.unpack_from('<I', data, exports + 24)[0] == 1, label
                            nameptr = offset(struct.unpack_from('<I', data, exports + 32)[0])
                            assert string(struct.unpack_from('<I', data, nameptr)[0]) == expected, (arch, label, binary)
                            eat = offset(struct.unpack_from('<I', data, exports + 28)[0])
                            code = offset(struct.unpack_from('<I', data, eat)[0])
                            want = bytes.fromhex('60018052c0035fd6') if arch == 'arm64' else bytes.fromhex('b80b000000c3')
                            assert data[code:code + len(want)] == want, (arch, label, binary, 'wrong export target')
                            current = (data, library_bytes(binary))
                            if previous is not None:
                                assert current == previous, (frontend, arch, label, route, binary, repeat, 'retained/fresh DLL or library differs', [[i for i, (a, b) in enumerate(zip(old, new)) if a != b][:24] for old, new in zip(previous, current)])
                            previous = current
                            consumer_flags = ['/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/timestamp:0', '/out:' + str(work / 'consumer.exe'), work / 'consumer.obj', work / 'x.lib'] if frontend == 'lld' else ['-m', 'i386pe' if arch == 'i386' else 'i386pep', '--entry=' + prefix.decode() + 'mainCRTStartup', '--no-insert-timestamp', '-o', work / 'consumer.exe', work / 'consumer.obj', work / 'x.lib']
                            run(binary, consumer_flags, cache)
                            image, opt, offset, string = pe(work / 'consumer.exe')
                            imports = offset(struct.unpack_from('<I', image, opt + (104 if arch == 'i386' else 120))[0])
                            assert string(struct.unpack_from('<I', image, imports + 12)[0]) == module, (arch, label, 'DLL identity')
                            thunk = offset(struct.unpack_from('<I', image, imports)[0])
                            hint = struct.unpack_from('<I' if arch == 'i386' else '<Q', image, thunk)[0]
                            assert string(hint + 2) == expected, (arch, label, 'import identity')
                        cases.append(dict(frontend=frontend, arch=arch, case=label, route=route, accepted=accepted, binary=binary, public_hex=public.hex(), target_hex=target.hex(), module_hex=module.hex(), expected_hex=expected.hex()))
                # Raw bytes and an actual replacement character must coexist.
                label, route = 'raw-collision', 'loose'
                input_file = work / 'x.obj'
                identities = [b'a\xffb', b'a\x80b', 'a\ufffdb'.encode()]
                module = b'x\xff.dll'
                (work / 'x.obj').write_bytes(replace_symbol(template, b'implfunc', prefix + b'foo'))
                entries = [b'"' + name + b'"=foo @' + str(17 + i).encode() + b'\n' for i, name in enumerate(identities)]
                (work / 'x.def').write_bytes(b'LIBRARY "' + module + b'"\nEXPORTS\n' + b''.join(entries))
                source.write_text('.text\n.globl ' + prefix.decode() + 'mainCRTStartup\n' + prefix.decode() + 'mainCRTStartup: ret\n.data\n' + ''.join(('.long ' if arch == 'i386' else '.quad ') + '__imp_lookup' + str(i) + '\n' for i in range(3)))
                subprocess.run(['clang', '--target=' + triple + '-pc-windows-msvc', '-c', str(source), '-o', str(work / 'multi.obj')], check=True)
                consumer = (work / 'multi.obj').read_bytes()
                for i, name in enumerate(identities):
                    consumer = replace_symbol(consumer, b'__imp_lookup' + str(i).encode(), b'__imp_' + prefix + name)
                (work / 'consumer.obj').write_bytes(consumer)
                for binary in [reference, candidate]:
                    previous = None
                    for repeat in range(3):
                        cache = '0' if repeat == 0 else str(work / ('cache-' + arch))
                        collision_flags = [str(work / 'x.obj') if str(arg) == str(work / 'provider.a') else arg for arg in dll_flags]
                        run(binary, collision_flags, cache)
                        data, opt, offset, string = pe(work / 'x.dll')
                        exports = offset(struct.unpack_from('<I', data, opt + (96 if arch == 'i386' else 112))[0])
                        assert struct.unpack_from('<I', data, exports + 24)[0] == 3
                        ptr = offset(struct.unpack_from('<I', data, exports + 32)[0])
                        actual = [string(struct.unpack_from('<I', data, ptr + i * 4)[0]) for i in range(3)]
                        assert actual == sorted(identities), (frontend, arch, actual)
                        current = (data, library_bytes(binary))
                        if previous is not None:
                            assert current == previous
                        previous = current
                        run(binary, consumer_flags, cache)
                        data, opt, offset, string = pe(work / 'consumer.exe')
                        imports = offset(struct.unpack_from('<I', data, opt + (104 if arch == 'i386' else 120))[0])
                        assert string(struct.unpack_from('<I', data, imports + 12)[0]) == module
                        ptr = offset(struct.unpack_from('<I', data, imports)[0])
                        size, fmt = (4, '<I') if arch == 'i386' else (8, '<Q')
                        names = {string(struct.unpack_from(fmt, data, ptr + i * size)[0] + 2) for i in range(3)}
                        assert names == set(identities), (frontend, arch, names)
                    cases.append(dict(frontend=frontend, arch=arch, case=label, binary=binary, accepted=True))
    report = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(), 'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(), 'gnu_reference_archive_dates_normalized': True, 'cases': cases}
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(cases)} DLL/import-consumer rows passed, each uncached and twice cached')


if __name__ == '__main__':
    main()
