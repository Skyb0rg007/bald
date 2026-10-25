#!/usr/bin/env python3
"""F28-R5: file-ending DEF whitespace, complete DLLs and import consumers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


def pe(path):
    data = path.read_bytes()
    header = struct.unpack_from('<I', data, 60)[0]
    optional = header + 24
    sections = optional + struct.unpack_from('<H', data, header + 20)[0]

    def offset(rva):
        for i in range(struct.unpack_from('<H', data, header + 6)[0]):
            size, start, raw, at = struct.unpack_from('<IIII', data, sections + 40 * i + 8)
            if start <= rva < start + min(size, raw):
                return at + rva - start
        raise AssertionError(f'unmapped RVA {rva}')

    def string(rva):
        at = offset(rva)
        return data[at:data.index(0, at)]

    return data, optional, offset, string


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    binaries = [reference_lld('lld-link'), str(args.binary.resolve())]
    records = []
    with tempfile.TemporaryDirectory(prefix='seventh-three-') as directory:
        work = Path(directory)

        def run(argv, cache='0'):
            return subprocess.run(list(map(str, argv)), capture_output=True,
                                  env=dict(os.environ, BALD_CACHE=cache, RAYON_NUM_THREADS='1'), timeout=120)

        def checked(argv):
            result = run(argv)
            assert result.returncode == 0, (argv, result.stderr)
            return result

        source = work / '11.s'
        source.write_text('.text\n.globl mainCRTStartup, foo, a, "foo\x0c"\nmainCRTStartup:\nfoo:\na: mov $11, %eax\nret\n"foo\x0c": mov $22, %eax\nret\n')
        checked(['clang', '--target=x86_64-pc-windows-msvc', '-c', source, '-o', work / '11.obj'])
        # Build a consumer, then replace its COFF undefined name with each byte identity.
        source = work / 'consumer.s'
        source.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad __imp_lookup\n')
        checked(['clang', '--target=x86_64-pc-windows-msvc', '-c', source, '-o', work / 'template.obj'])
        template = (work / 'template.obj').read_bytes()
        for label, name, entry, ending in [
            ('public-lf', b'a', b'a\x0c', b'\n'),
            ('public-no-lf', b'a', b'a\x0c', b''),
            ('public-crlf', b'a', b'a\x0c', b'\r\n'),
            ('alias-lf', b'a', b'a=foo\x0c', b'\n'),
            ('alias-padding', b'a', b'a=foo\x0c \t', b'\n'),
            ('alias-crlf', b'a', b'a=foo\x0c', b'\r\n'),
            ('quoted-public', b'a\x0c', b'"a\x0c"=foo', b'\n'),
            ('interior-public', b'a\x0cb', b'a\x0cb=foo', b'\n'),
            ('before-equal', b'a\x0c', b'a\x0c=foo', b'\n'),
            ('plain', b'a', b'a=foo', b'\n'),
            ('quoted-target', b'a', b'a="foo\x0c"', b'\n'),
            ('before-comment', b'a', b'a=foo\x0c', b'\n; final comment\n'),
            ('before-statement', b'a', b'a=foo\x0c', b'\nSTACKSIZE 8192\n'),
        ]:
            definition = work / 'x.def'
            definition.write_bytes(b'LIBRARY sample\nSTACKSIZE 8192\nEXPORTS\n' + entry + ending)
            consumer = bytearray(template)
            symbols, count = struct.unpack_from('<II', consumer, 8)
            strings = symbols + count * 18
            added = len(consumer) - strings
            for i in range(count):
                at = symbols + i * 18
                zero, index = struct.unpack_from('<II', consumer, at)
                if zero == 0 and consumer[strings + index:consumer.index(0, strings + index)] == b'__imp_lookup':
                    struct.pack_into('<II', consumer, at, 0, added)
            consumer.extend(b'__imp_' + name + b'\0')
            struct.pack_into('<I', consumer, strings, len(consumer) - strings)
            (work / 'consumer.obj').write_bytes(consumer)
            for binary in binaries:
                previous = None
                for repeat in range(3):
                    dll, lib = work / 'x.dll', work / 'x.lib'
                    command = [binary, '/dll', '/noentry', '/nodefaultlib', '/timestamp:0', '/out:' + str(dll), '/implib:' + str(lib), '/def:' + str(definition), work / '11.obj']
                    result = run(command, '0' if repeat == 0 else str(work / 'cache'))
                    assert result.returncode == 0, (name, binary, result.stderr)
                    data, opt, offset, string = pe(dll)
                    exports = offset(struct.unpack_from('<I', data, opt + 112)[0])
                    assert struct.unpack_from('<I', data, exports + 24)[0] == 1
                    names = offset(struct.unpack_from('<I', data, exports + 32)[0])
                    assert string(struct.unpack_from('<I', data, names)[0]) == name
                    assert struct.unpack_from('<Q', data, opt + 72)[0] == 8192
                    if previous is not None:
                        assert previous == data, 'cache replay differs'
                    previous = data
                    checked([binary, '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/out:' + str(work / 'consumer.exe'), work / 'consumer.obj', lib])
                    image, opt, offset, string = pe(work / 'consumer.exe')
                    imports = offset(struct.unpack_from('<I', image, opt + 120)[0])
                    assert string(struct.unpack_from('<I', image, imports + 12)[0]) == b'sample.dll'
                    thunk = offset(struct.unpack_from('<I', image, imports)[0])
                    hint_name = struct.unpack_from('<Q', image, thunk)[0]
                    assert string(hint_name + 2) == name
                records.append({'case': 'definition-' + label, 'binary': binary, 'accepted': True})
    report = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(), 'candidate_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(), 'cases': records}
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(records)} reference/candidate cases passed, with repeated and fresh links')


if __name__ == '__main__':
    main()
