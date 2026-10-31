#!/usr/bin/env python3
"""Retained ELF regression fixtures. Run with --linker target/debug/bald."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--linker", required=True, type=Path)
args = parser.parse_args()
linker = args.linker.resolve()

def run(*cmd):
    result = subprocess.run([str(x) for x in cmd], capture_output=True)
    assert result.returncode == 0, (cmd, result.stderr.decode())
    return result.stdout.decode()

def sections(path):
    data = Path(path).read_bytes()
    bits = data[4]
    fmt = "<IIQQQQIIQQ" if bits == 2 else "<IIIIIIIIII"
    off = struct.unpack_from("<Q" if bits == 2 else "<I", data, 40 if bits == 2 else 32)[0]
    stride, count, names = struct.unpack_from("<HHH", data, 58 if bits == 2 else 46)
    rows = [struct.unpack_from(fmt, data, off+i*stride) for i in range(count)]
    strings = rows[names]
    strings = data[strings[4]:strings[4]+strings[5]]
    return {strings[r[0]:].split(b"\0", 1)[0].decode(): r for r in rows}

with tempfile.TemporaryDirectory(prefix="bald-backlog-") as directory:
    os.chdir(directory)
    Path("ld.lld").symlink_to(linker)
    lld = Path(directory)/"ld.lld"
    def obj(name, source, triple="x86_64"):
        Path(name+".s").write_text(source)
        run("llvm-mc", "-filetype=obj", "-triple="+triple, name+".s", "-o", name+".o")
        return name+".o"
    def link(mode, output, *flags):
        run(lld if mode else linker, "--no-fork", *flags, "-o", output)
    def script(text):
        Path("s.ld").write_text(text)
        return ["-T", "s.ld"]
    basic = obj("basic", ".globl _start\n_start: ret\n")
    member = obj("member", ".globl foo\nfoo: ret\n")
    run("ar", "rc", "libm.a", member)
    for explicit in [True, False]:
        script("ENTRY(foo)")
        link(True, "entry", "-r", basic, "libm.a", *(["-T", "s.ld"] if explicit else ["s.ld"]))
        assert " foo" in run("nm", "entry"), "F1848"
    for triple, width, output_name, pattern, kind, stride in [
        ("i386", ".long", ".rela", ".rel .rel.*", 9, 8),
        ("x86_64", ".quad", ".rel.dyn", ".rela .rela.*", 4, 24),
    ]:
        source = obj("info", ".globl _start\n_start: ret\n.data\np: "+width+" _start\n", triple)
        link(True, "info", "-pie", source, *script("SECTIONS { . = 0x1000; .text : { *(.text) } .data : { *(.data) } "+output_name+" (INFO) : { *("+pattern+") } }"))
        row = sections("info")[output_name]
        assert (row[1], row[9]) == (kind, stride), ("F1856", row)
    for binding in [".globl", ".weak", ".globl foo\n.type foo,@gnu_unique_object\n#"]:
        source = ".section .text.foo,\"axG\",@progbits,foo,comdat\n"+binding+" foo\nfoo: ret\n"
        a, b = obj("a", source), obj("b", source)
        link(False, "comdat", "-r", a, b)
        assert " foo" in run("nm", "comdat"), "F1874"
    no = obj("no", ".text\nf: ret\n")
    note = obj("note", ".text\ng: ret\n.section .note.GNU-stack,\"\",@progbits\n")
    for flag in ["execstack", "noexecstack"]:
        for inputs in [[no], [no, note], [note, no]]:
            link(False, "stack", "-r", "-z", flag, *inputs)
            row = sections("stack")[".note.GNU-stack"]
            expected = flag == "execstack" and inputs[0] == no
            assert bool(row[2] & 4) == expected, ("F1926", flag, inputs, row)
    weak = obj("weak", ".globl _start\n_start: ret\n.data\n.quad hidden\n.section .omit,\"ae\"\n.weak hidden\nhidden: .quad 7\n")
    for mode in [False, True]:
        link(mode, "weak", weak)
    marker = obj("marker", ".globl _start\n_start: ret\n.section bar,\"aw\"\n.quad 2\n.section baz,\"aw\"\n.quad 3\n.data\n.weak __start_bar,__stop_bar\n.quad __start_bar,__stop_bar\n")
    link(False, "marker", marker, *script("SECTIONS { .text : { *(.text) } .data : { *(.data) *(bar) } bar : { *(baz) } }"))
    row = sections("marker")[".data"]
    assert Path("marker").read_bytes()[row[4]:row[4]+16] == bytes(16), "F1967"
    dyn = obj("dyn", ".globl _start\n_start: ret\n.data\n.quad _start\n")
    for text in ["SECTIONS { /DISCARD/ : { *(.rela.dyn) } } INSERT AFTER .text;", "SECTIONS { . = 0x1000; .text : { *(.text) } .data : { *(.data) } /DISCARD/ : { *(.rela.dyn) } }"]:
        link(False, "dyn", "-pie", dyn, *script(text))
        assert sections("dyn")[".rela.dyn"][5] > 0, "F1946"
    # Dead COMDAT FDEs must be removed in partial links as well as GC links.
    framed = ".section .text.foo,\"axG\",@progbits,foo,comdat\n.globl foo\nfoo:\n.cfi_startproc\nret\n.cfi_endproc\n"
    a, b = obj("fa", framed), obj("fb", framed)
    link(False, "frames", "-r", a, b)
    assert run("readelf", "-wf", "frames").count(" FDE ") == 1, "F1877"
    for triple, anchor in [("armv7", ".ARM.exidx"), ("powerpc64", ".branch_lt"), ("powerpc64le", ".glink")]:
        source = obj("target", ".text\n.globl _start\n_start:\n.long 0\n", triple)
        for direction in ["BEFORE", "AFTER"]:
            link(True, "insert", source, *script("SECTIONS { .extra : { BYTE(1) } } INSERT "+direction+" "+anchor+";"))
    gc = obj("gc", ".globl _start\n_start: ret\n.data\n.quad __start_scnfoo,__stop_scnfoo\n.section scnfoo,\"a\"\n.quad 1\n")
    link(False, "gc", "--gc-sections", "-u", "__start_scnfoo", gc, *script("SECTIONS { .text : { *(.text) } .data : { *(.data) } __start_scnfoo = .; scnfoo : { *(scnfoo) } __stop_scnfoo = .; }"))
    assert sections("gc").get("scnfoo", [0]*6)[5] == 0, "F1941"
    # Compare debug relocations when equal-sized COMDATs have different symbols.
    def debug_copy(label):
        return ".section .text.foo,\"axG\",@progbits,sig,comdat\n.globl "+label+"\n"+label+": ret\n.section .debug_info,\"\",@progbits\n.quad "+label+"\n"
    a, b = obj("da", debug_copy("one")), obj("db", debug_copy("two"))
    link(False, "debug", a, b, "-e", "one")
    row = sections("debug")[".debug_info"]
    words = Path("debug").read_bytes()[row[4]:row[4]+row[5]]
    assert struct.unpack_from("<Q", words, 8)[0] == 0, "F1889"
    # A converted absolute FDE pointer must agree with the actual function.
    source = obj("absolute", ".text\n.globl _start\n_start: nop\n.Lf: ret\n.section .eh_frame,\"a\",@progbits\n.Lcie: .long .Lcend-.-4\n.long 0\n.byte 1\n.asciz \"zR\"\n.uleb128 1\n.sleb128 -8\n.uleb128 16\n.uleb128 1\n.byte 0\n.byte 0x0c,7,8\n.balign 8\n.Lcend: .long .Lfend-.-4\n.long .-.Lcie\n.quad .Lf\n.quad 1\n.uleb128 0\n.balign 8\n.Lfend: .long 0\n")
    for pic in ["-pie", "-shared"]:
        link(False, "absolute", pic, "--eh-frame-hdr", source)
        symbols = run("nm", "absolute")
        entry = int(next(line.split()[0] for line in symbols.splitlines() if line.endswith(" _start")), 16)
        frames = run("readelf", "-wf", "absolute")
        assert ("pc=%016x" % (entry+1)) in frames, ("F1968", frames)
    Path("dead.cc").write_text("int f(int x){try{if(x>100)throw x;}catch(int e){return e;}return x;} int main(){return 0;}")
    run("g++", "-ffunction-sections", "-fno-pic", "-c", "dead.cc", "-o", "dead.o")
    link(True, "dead", "--gc-sections", "-e", "main", "dead.o", "-L/usr/lib/x86_64-linux-gnu", "-L/usr/lib/gcc/x86_64-linux-gnu/14", "-lstdc++")
    print("backlog regression fixtures passed")
