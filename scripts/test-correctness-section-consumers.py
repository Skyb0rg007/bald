#!/usr/bin/env python3
"""Complete-link expression and ASCIZ regressions, including retained script edits."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile


def run(args):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=120)
    tool = Path(str(args[0]))
    if result.returncode == 0 and tool.name in ('ld', 'ld.lld') and tool.is_symlink():
        out = Path(str(args[args.index('-o') + 1]))
        before = out.read_bytes()
        repeated = subprocess.run(list(map(str, args)), capture_output=True, timeout=120)
        assert repeated.returncode == 0, repeated.stderr
        assert out.read_bytes() == before, 'unchanged retained link changed output'
    return result


def section(path, name):
    b = path.read_bytes()
    off = struct.unpack_from('<Q', b, 40)[0]
    size, count, names = struct.unpack_from('<HHH', b, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', b, off + i * size) for i in range(count)]
    h = headers[names]
    strings = b[h[4]:h[4] + h[5]]
    for h in headers:
        if strings[h[0]:].split(b'\0', 1)[0] == name:
            return b[h[4]:h[4] + h[5]]
    raise AssertionError(name)


def symbols(path):
    b = path.read_bytes()
    off = struct.unpack_from('<Q', b, 40)[0]
    stride, count = struct.unpack_from('<HH', b, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', b, off + i * stride) for i in range(count)]
    result = {}
    for h in headers:
        if h[1] != 2:
            continue
        strings = headers[h[6]]
        names = b[strings[4]:strings[4] + strings[5]]
        for pos in range(h[4], h[4] + h[5], h[9]):
            name, info, other, index, value, size = struct.unpack_from('<IBBHQQ', b, pos)
            name = names[name:].split(b'\0', 1)[0].decode()
            if name in ('chosen', 'tail'):
                result[name] = (value, index == 0xfff1)
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--bald', type=Path, default=Path('target/release/bald'))
    args = p.parse_args()
    root = Path(__file__).resolve().parent
    import sys
    sys.path.insert(0, str(root))
    from reference_lld import reference_lld
    reference = Path(reference_lld('ld.lld'))
    with tempfile.TemporaryDirectory(prefix='bald-section-consumers-') as d:
        work = Path(d)
        candidate = args.bald.resolve()
        for mode in ['ld', 'ld.lld']:
            (work / mode).symlink_to(candidate)
        (work / 'entry.s').write_text('.globl _start\n.text\n_start: mov $60,%eax\nmov $chosen,%edi\nsyscall\n')
        assert run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o']).returncode == 0
        count = 0
        # Reuse each output/cache path while changing the script and personality.
        for vma in [0x400000, 0x800000, 0]:
            for offset in [0, 1, 7]:
                for expr in ['start ? 11 : 22', '. ? 11 : 22', 'ADDR(.text) ? 11 : 22', '(start ? 1 : 0) ? 11 : 22', 'ALIGN(start)', 'ALIGN(., start)', 'ALIGN(ABSOLUTE(start))']:
                    script = f'SECTIONS {{ . = {vma}; .text : {{ start = .; . += {offset}; chosen = {expr}; *(.text) }} }}'
                    (work / 'layout.ld').write_text(script)
                    images = []
                    for linker, name in [(work / 'ld.lld', 'candidate'), (reference, 'reference')]:
                        out = work / name
                        r = run([linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out])
                        assert r.returncode == 0, (script, r.stderr)
                        images.append(symbols(out)['chosen'])
                    assert images[0] == images[1], (script, images)
                    if vma and offset == 0 and '?' in expr:
                        assert run([work / 'candidate']).returncode == 11
                    count += 1
        for vma in [0, 0x400000]:
            for expr in ['start', '.', 'ADDR(.text)', 'ABSOLUTE(start)', '1', '0']:
                (work / 'layout.ld').write_text(f'SECTIONS {{ . = {vma}; .text : {{ start = .; ASSERT({expr}, "truth"); chosen = 11; *(.text) }} }}')
                results = []
                for linker, name in [(work / 'ld.lld', 'candidate'), (reference, 'reference')]:
                    out = work / name
                    out.unlink(missing_ok=True)
                    r = run([linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out])
                    results.append(r.returncode == 0)
                    if r.returncode:
                        assert not out.exists()
                assert results[0] == results[1], (vma, expr, results)
                count += 1
        for mode, linker in [('ld', 'ld'), ('ld.lld', reference)]:
            for expr in ['ALIGN(0)', 'ALIGN(1)', 'ALIGN(3)', 'ALIGN(16)', 'ALIGN(0,0)', 'ALIGN(0,3)', 'ALIGN(.,3)', 'ALIGN(start)', 'ALIGN(.,start)']:
                (work / 'layout.ld').write_text(f'SECTIONS {{ .text 0x600000 : {{ start = .; . += 1; chosen = {expr}; *(.text) }} }}')
                results = []
                for tool, name in [(work / mode, 'candidate'), (linker, 'reference')]:
                    out = work / name
                    out.unlink(missing_ok=True)
                    r = run([tool, '-T', work / 'layout.ld', work / 'entry.o', '-o', out])
                    results.append((r.returncode == 0, symbols(out).get('chosen') if r.returncode == 0 else None))
                    if r.returncode:
                        assert not out.exists()
                assert results[0] == results[1], (mode, expr, results)
                count += 1
        for mode, linker in [('ld', 'ld'), ('ld.lld', reference)]:
            for text in ['', 'abc', r'a\400b', r'a\401b', r'a\477b', r'a\500b', r'a\600b', r'a\777b', r'a\7777b', r'a\377b', r'a\378b', r'a\000b', r'a\1234b', r'a\nb']:
                script = 'SECTIONS { . = 0x400000; .text : { *(.text) } chosen = 11; .data : { BYTE(0x5a); ASCIZ "' + text + '" tail = .; BYTE(0xa5); } }'
                (work / 'layout.ld').write_text(script)
                images = []
                for tool, name in [(work / mode, 'candidate'), (linker, 'reference')]:
                    out = work / name
                    r = run([tool, '-T', work / 'layout.ld', work / 'entry.o', '-o', out])
                    assert r.returncode == 0, (script, r.stderr)
                    images.append((section(out, b'.data'), symbols(out)['tail']))
                assert images[0] == images[1], (mode, text, images)
                count += 1
        print(f'{count} complete reference comparisons passed, including repeated output/script edits')


if __name__ == '__main__':
    main()
