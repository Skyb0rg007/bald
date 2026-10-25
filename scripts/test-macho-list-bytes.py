#!/usr/bin/env python3
"""Mach-O list identity regression: decode actual export tries without UTF-8 loss."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from reference_lld import reference_lld


def run(args, cache='0'):
    result = subprocess.run(list(map(str, args)), capture_output=True,
                            env=dict(os.environ, BALD_CACHE=str(cache)), timeout=180)
    assert result.returncode == 0, (args, result.stderr)


def image(path):
    data = path.read_bytes()
    symbols, exports, public = {}, set(), set()
    at, trie = 32, None
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, at)
        if cmd == 2:
            symoff, count, stroff, _ = struct.unpack_from('<IIII', data, at + 8)
            for i in range(count):
                name, kind, _, _, value = struct.unpack_from('<IBBHQ', data, symoff + 16*i)
                if not kind & 0xe0:
                    start = stroff + name
                    name_bytes = data[start:data.index(0, start)]
                    symbols[name_bytes] = value
                    if kind & 1 and not kind & 0x10:
                        public.add(name_bytes)
        elif cmd == 0x80000022:
            trie = struct.unpack_from('<II', data, at + 40)
        elif cmd == 0x80000033:
            trie = struct.unpack_from('<II', data, at + 8)
        at += size
    if trie and trie[1]:
        blob = data[trie[0]:trie[0]+trie[1]]
        def uleb(at):
            value, shift = 0, 0
            while True:
                byte = blob[at]
                at += 1
                value |= (byte & 127) << shift
                if byte < 128:
                    return value, at
                shift += 7
        def node(at, prefix):
            terminal, at = uleb(at)
            if terminal:
                exports.add(prefix)
            at += terminal
            count = blob[at]
            at += 1
            for _ in range(count):
                end = blob.index(0, at)
                edge = blob[at:end]
                child, at = uleb(end + 1)
                node(child, prefix + edge)
        node(0, b'')
    return symbols, exports, public


def main():
    binary = str(Path(sys.argv[1]).resolve())
    reference = reference_lld('ld64.lld')
    count = 0
    with tempfile.TemporaryDirectory(prefix='bald-list-bytes-') as tmp:
        work = Path(tmp)
        for arch in ('x86_64', 'arm64'):
            names = [b'_foo', b'_other', b'_foo\xff', b'\xff_foo']
            for space in ('\u00a0', '\u2003', '\u0085'):
                names += [(space + '_foo').encode(), ('_foo' + space).encode()]
            all_names = names + [b'_foo\x0b', b'\x0b_foo']
            asm = b'.subsections_via_symbols\n.text\n' + b''.join(b'.globl "'+n+b'"\n"'+n+b'": ret\n' for n in all_names)
            (work/'x.s').write_bytes(asm)
            run(['clang', '-target', arch+'-apple-macos11', '-c', work/'x.s', '-o', work/'x.o'])
            prefix = ['-arch', arch, '-platform_version', 'macos', '11', '11', '-dylib', work/'x.o']
            for kind in ('exported', 'unexported'):
                flag = '-'+kind+'_symbols_list'
                # Real names, ASCII padding/comments, and arbitrary-byte wildcard prefixes.
                cases = [(n + b'\n', {n}) for n in names]
                cases += [(b' \t_foo \t# comment\r\n\n#ignored\n', {b'_foo'}),
                          (b'\x0b\x0c_foo\x0b\x0c\n', {b'_foo'}),
                          (b'\x0b_foo\n', {b'_foo'}), (b'_foo\x0b\n', {b'_foo'}),
                          (b'\x0b_foo\x0b\n', {b'_foo'}),
                          (b'_foo\xff*\n', {b'_foo\xff'}), (b'\n', set())]
                for index, (text, selected) in enumerate(cases):
                    (work/'names').write_bytes(text)
                    args = [*prefix, flag, work/'names', '-o', work/'out']
                    run([reference, *args])
                    expected = selected if kind == 'exported' else set(all_names)-selected
                    assert image(work/'out')[2] == expected, (arch, kind, index, text, image(work/'out'), expected)
                    fresh_bytes = None
                    for cache in ('0', work/'cache', work/'cache'):
                        run([binary, '-flavor', 'darwin', *args], cache)
                        actual_bytes = (work/'out').read_bytes()
                        if fresh_bytes is None:
                            fresh_bytes = actual_bytes
                        assert actual_bytes == fresh_bytes, (arch, kind, index, 'retained/fresh bytes')
                        assert image(work/'out')[1] == expected, (arch, kind, index, image(work/'out')[1], expected)
                        count += 1
            # Byte-only roots must pull an otherwise unreferenced archive member.
            (work/'names').write_bytes(b'_foo\xff\n')
            run(['llvm-ar', 'rcs', work/'x.a', work/'x.o'])
            archive_args = [*prefix[:-1], work/'x.a', '-exported_symbols_list', work/'names', '-o', work/'out']
            for tool in (reference, binary):
                run([tool, *(['-flavor', 'darwin'] if tool == binary else []), *archive_args])
                assert image(work/'out')[2] == {b'_foo\xff'}
                if tool == binary:
                    assert image(work/'out')[1] == {b'_foo\xff'}
                count += 1
            # Re-export matching and dylib roots share the byte policy too.
            provider = work/'provider.dylib'
            # Use a provider whose trie preserves 0xff (the reference emitter drops it).
            run([binary, '-flavor', 'darwin', *prefix, '-install_name', provider, '-o', provider])
            (work/'root.s').write_text('.text\n.globl _root\n_root: ret\n')
            run(['clang', '-target', arch+'-apple-macos11', '-c', work/'root.s', '-o', work/'root.o'])
            reexport_args = [*prefix[:-1], work/'root.o', provider, '-reexported_symbols_list', work/'names', '-o', work/'out']
            for tool in (reference, binary):
                run([tool, *(['-flavor', 'darwin'] if tool == binary else []), *reexport_args])
                if tool == binary:
                    assert image(work/'out')[1] == {b'_root', b'_foo\xff'}
                else:
                    assert b'_root' in image(work/'out')[2]
                count += 1
            # Shared order reader must preserve byte and Unicode edges too.
            ordered = names[::-1]
            (work/'order').write_bytes(b'\n'.join(ordered)+b'\n')
            args = [*prefix, '-order_file', work/'order', '-o', work/'out']
            for tool in (reference, binary):
                run([tool, *(['-flavor', 'darwin'] if tool == binary else []), *args])
                addresses = image(work/'out')[0]
                assert sorted(ordered, key=addresses.__getitem__) == ordered, (arch, tool, sorted(ordered, key=addresses.__getitem__), ordered)
                count += 1
            # Qualifiers must be filtered after late/changed/inferred target selection.
            foreign = 'arm64' if arch == 'x86_64' else 'x86_64'
            for edit in (False, True):
                selected = [b'_foo\xff', b'_foo\xc2\xa0', b'_other', b'_foo']
                if edit:
                    selected.reverse()
                records = [foreign.encode()+b':'+n for n in selected[::-1]]
                records += [arch.encode()+b':x.o:'+n for n in selected]
                (work/'order').write_bytes(b'\n'.join(records)+b'\n')
                for placement in ('early', 'late', 'changed', 'inferred'):
                    args = [*prefix[2:], '-order_file', work/'order', '-o', work/'out']
                    if placement == 'early':
                        args = ['-arch', arch, *args]
                    elif placement == 'late':
                        args += ['-arch', arch]
                    elif placement == 'changed':
                        args = ['-arch', foreign, *args, '-arch', arch]
                    run([reference, *(['-arch', arch] if placement == 'inferred' else []), *args])
                    addresses = image(work/'out')[0]
                    assert sorted(selected, key=addresses.__getitem__) == selected, (arch, placement, edit, sorted(selected, key=addresses.__getitem__))
                    count += 1
                    fresh_bytes = None
                    for cache in ('0', work/'target-cache', work/'target-cache'):
                        run([binary, '-flavor', 'darwin', *args], cache)
                        addresses = image(work/'out')[0]
                        assert sorted(selected, key=addresses.__getitem__) == selected, (arch, placement, edit)
                        actual_bytes = (work/'out').read_bytes()
                        if fresh_bytes is None:
                            fresh_bytes = actual_bytes
                        assert actual_bytes == fresh_bytes, (arch, placement, edit, 'retained/fresh bytes')
                        count += 1
        print(f'passed {count} complete candidate/control links (byte export tries and order addresses)')


if __name__ == '__main__':
    main()
