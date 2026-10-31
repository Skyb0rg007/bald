"""PE script content flags and entry regression checks; pass the bald binary."""
import pathlib
import struct
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()


def run(*args):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True)
    assert result.returncode == 0, (args, result.stdout, result.stderr)
    return result


def image(path):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    count, optional = struct.unpack_from('<H12xH', data, pe + 6)
    entry = struct.unpack_from('<I', data, pe + 40)[0]
    sections = {}
    for i in range(count):
        at = pe + 24 + optional + 40 * i
        name = data[at:at + 8].rstrip(b'\0')
        size, rva, raw, off = struct.unpack_from('<IIII', data, at + 8)
        flags = struct.unpack_from('<I', data, at + 36)[0]
        sections[name] = (rva, size, flags, data[off:off + raw])
    return entry, sections


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    for arch in ['x86_64', 'i686']:
        ld = root / (arch + '-w64-mingw32-ld')
        ld.symlink_to(binary)
        prefix = '_' if arch == 'i686' else ''
        source = root / 'input.s'
        source.write_text(f''' .text
.globl {prefix}mainCRTStartup
nop
{prefix}mainCRTStartup: ret
.data
.long 0x12345678
.bss
.space 16
''')
        obj = root / 'input.o'
        run('clang', '--target=' + arch + '-w64-mingw32', '-c', source, '-o', obj)
        script = root / 'layout.x'
        script.write_text('''SECTIONS {
.text : { *(.text) LONG(-1) }
.heap : { . = . + 8192; }
.mix : { *(.data) *(.bss) }
x1 = DEFINED(later) ? 1 : 2;
.only : { LONG(x1) }
later = 5;
}''')
        out = root / 'out.exe'
        run(ld, obj, '-T', script, '-o', out)
        entry, sections = image(out)
        assert entry == sections[b'.text'][0] + 1, (arch, entry, sections)
        assert sections[b'.text'][2] == 0x60000020, sections
        assert sections[b'.heap'][2] == 0xc0000080, sections
        assert sections[b'.mix'][2] == 0xc0000040, sections
        assert sections[b'.mix'][3][:4] == b'\x78\x56\x34\x12', sections
        assert sections[b'.only'][2] == 0x40000000, sections
        assert sections[b'.only'][3][:4] == b'\x02\0\0\0', sections
        for dll in [[], ['--dll']]:
            run(ld, obj, '-e', '', *dll, '-o', out)
            assert image(out)[0] == 0
        run(ld, obj, '-e', prefix + 'mainCRTStartup@8', '-o', out)
        entry, sections = image(out)
        assert entry == sections[b'.text'][0] + 1, (arch, entry)
        run(ld, obj, '-e', prefix + 'mainCRTStartup@8', '--disable-stdcall-fixup', '-o', out)
        entry, sections = image(out)
        assert entry == sections[b'.text'][0], (arch, entry)
        source.write_text(f'.text\n nop\n.globl "{prefix}custom@8"\n"{prefix}custom@8": ret\n')
        run('clang', '--target=' + arch + '-w64-mingw32', '-c', source, '-o', obj)
        run(ld, obj, '-e', prefix + 'custom', '-o', out)
        entry, sections = image(out)
        assert entry == sections[b'.text'][0] + 1, (arch, entry)
print('PE script storage and entry regressions passed')
