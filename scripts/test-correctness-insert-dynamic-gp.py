#!/usr/bin/env python3
"""F2169/F2171/F2173: declared INSERT headers, renamed tables and GP exports."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
def run(args):
    result = subprocess.run(list(map(str, args)), capture_output=True,
                            env=dict(os.environ, BALD_CACHE="off"))
    assert result.returncode == 0, (args, result.stderr.decode())
    return result.stdout.decode()

def sections(path):
    data = path.read_bytes()
    off = struct.unpack_from("<Q", data, 40)[0]
    stride, count, strings = struct.unpack_from("<HHH", data, 58)
    headers = [struct.unpack_from("<IIQQQQIIQQ", data, off+i*stride) for i in range(count)]
    h = headers[strings]
    names = data[h[4]:h[4]+h[5]]
    return {names[h[0]:].split(b"\0")[0].decode(): (i, h) for i, h in enumerate(headers)}

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    def obj(triple, source, name="input"):
        src, out = root/(name+".s"), root/(name+".o")
        src.write_text(source)
        run(["llvm-mc", "-triple="+triple, "-filetype=obj", src, "-o", out])
        return out
    for mode in ["ld", "ld.lld"]:
        linker = root/mode
        linker.symlink_to(binary)
        for triple in ["x86_64", "aarch64", "riscv64"]:
            o = obj(triple, '.globl _start\n.text\n_start: .long 0\n.section .tag,"a"\n.long 1\n.data\n.long 2\n')
            script = root/"insert.ld"
            script.write_text('PHDRS { all PT_LOAD FILEHDR PHDRS FLAGS(7); stk PT_GNU_STACK FLAGS(7); } SECTIONS { .tag : { *(.tag) } :all } INSERT AFTER .text;')
            out = root/"out"
            run([linker, "-T", script, o, "-o", out])
            data = out.read_bytes()
            off = struct.unpack_from("<Q", data, 32)[0]
            stride, count = struct.unpack_from("<HH", data, 54)
            headers = [struct.unpack_from("<IIQQQQQQ", data, off+i*stride) for i in range(count)]
            assert [h[0] for h in headers] == [1, 0x6474e551], headers
            assert all(h[1] == 7 for h in headers), headers
            load = headers[0]
            for name in [".text", ".tag", ".data"]:
                h = sections(out)[name][1]
                assert load[3] <= h[3] and h[3]+h[5] <= load[3]+load[6]
        o = obj("riscv64", '.globl _start\n.text\n_start: nop\n.option norelax\nlla gp,__global_pointer$\n.section .sdata,"aw"\n.quad 1\n')
        dynamic = root/"dynamic.list"
        dynamic.write_text('{ "__global_pointer$"; };')
        empty = obj("riscv64", '.globl library_symbol\n.text\nlibrary_symbol: ret\n', "empty")
        empty_library = root/"libempty.so"
        run([linker, "-shared", empty, "-o", empty_library])
        for pie in [True, False]:
            for flags in [[], ["-E"], ["--export-dynamic-symbol=__global_pointer$"], ["--dynamic-list", dynamic]]:
                run([linker, "--dynamic-linker=/lib/ld.so", *(["-pie"] if pie else []), *flags, o, empty_library, "-o", out])
                symbols = run(["llvm-readelf", "--dyn-syms", out])
                expected = bool(flags) or (mode == "ld" and not pie)
                assert ("__global_pointer$" in symbols) == expected, (mode, pie, flags, symbols)
        dependency = obj("riscv64", '.globl pointer\n.data\npointer: .quad __global_pointer$\n', "dependency")
        library = root/"libgp.so"
        run([linker, "-shared", dependency, "-o", library])
        run([linker, "-pie", o, library, "-o", out])
        assert "__global_pointer$" in run(["llvm-readelf", "--dyn-syms", out])
    patch = obj("x86_64", '.globl _start\n.text\n_start: movb $0x90,_start(%rip)\nmov $42,%edi\nmov $60,%eax\nsyscall\n.section .tag,"a"\n.long 1\n')
    script.write_text('PHDRS { all PT_LOAD FILEHDR PHDRS FLAGS(7); } SECTIONS { .tag : { *(.tag) } :all } INSERT AFTER .text;')
    for linker in [root/"ld", root/"ld.lld"]:
        run([linker, "-T", script, patch, "-o", out])
        assert subprocess.run([out]).returncode == 42
    o = obj("x86_64", '.globl exported\n.text\nexported: ret\n')
    script = root/"tables.ld"
    script.write_text('SECTIONS { . = 0x1000; .text : { *(.text) } .strings : { *(.dynstr) } .symbols : { *(.dynsym) } }')
    run([root/"ld.lld", "-shared", "-T", script, o, "-o", out])
    table = sections(out)
    for name, (_, h) in table.items():
        if h[1] in [11, 6, 0x6ffffffe, 0x6ffffffd]:
            assert h[6] == table[".strings"][0], (name, h)
        if h[1] in [5, 0x6ffffff6, 0x6fffffff, 4, 9]:
            assert h[6] == table[".symbols"][0], (name, h)
print("F2169/F2171/F2173 passed")
