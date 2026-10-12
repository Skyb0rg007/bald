"""Check static PIE packaging and actual GCC/LLVM plugin behavior on x86-64 GNU/Linux.
Run with managed Python after scripts/build-release.sh -p bald.
"""
import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--binary", type=Path, default=Path("target/release/bald"))
parser.add_argument("--llvm-library", type=Path, required=True)
parser.add_argument("--adapter", type=Path, required=True)
args = parser.parse_args()
binary = args.binary.resolve()
environment = dict(os.environ, BALD_CACHE="0")

def run(command, expected=0):
    result = subprocess.run(list(map(str, command)), env=environment,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == expected, (command, result.returncode, result.stderr)
    return result.stdout

assert "DYN (Position-Independent Executable file)" in run(["readelf", "-h", binary])
assert "INTERP" not in run(["readelf", "-l", binary])
assert "NEEDED" not in run(["readelf", "-d", binary])
host = binary.with_name("bald-dynamic")
assert "NEEDED" in run(["readelf", "-d", host])

with tempfile.TemporaryDirectory(prefix="bald-release-runtime-") as temporary:
    directory = Path(temporary)
    c = directory / "start.c"
    c.write_text('void _start(void) { __asm__ volatile("syscall" :: "a"(60), "D"(42)); __builtin_unreachable(); }\n')
    obj = directory / "start.o"
    run(["gcc", "-flto", "-c", "-O2", "-ffreestanding", "-fno-pie", c, "-o", obj])
    gold = args.llvm_library.parent / "LLVMgold.so"
    assert gold.is_file(), gold
    llvm_obj = directory / "start-llvm.o"
    run(["clang", "-flto", "-c", "-O2", "-ffreestanding", "-fno-pie", c, "-o", llvm_obj])
    ir = directory / "answer.ll"
    ir.write_text('target triple = "x86_64-pc-windows-msvc"\ndefine i32 @answer() { ret i32 42 }\n')
    for flags in (["--no-fork"], []):
        output = directory / "gcc-lto"
        run([binary, *flags, "--threads=1", "-e", "_start", obj, "-o", output])
        run([output], expected=42)
        output = directory / "llvm-gold"
        run([binary, *flags, "--threads=1", "--plugin", gold, "-e", "_start", llvm_obj, "-o", output])
        run([output], expected=42)
        print("Passed LLVMgold fork=" + str(not flags), flush=True)
        for mode in ("full", "thin"):
            bitcode = directory / f"answer-{mode}.bc"
            run(["clang", "--target=x86_64-pc-windows-msvc", "-O2", "-c", f"-flto={mode}", ir, "-o", bitcode])
            output = directory / f"answer-{mode}.dll"
            command = [*flags, "--threads=1", "-shared", "/nodefaultlib", "--lto-library", args.llvm_library,
                       "--lto-adapter", args.adapter, bitcode, "/export:answer", "-o", output]
            run([binary, *command])
            # Embedded-helper discovery must work through the companion too.
            automatic = [item for item in command if item not in ("--lto-adapter", args.adapter)]
            output.unlink()
            run([binary, *automatic])
            data = output.read_bytes()
            pe = struct.unpack_from("<I", data, 0x3c)[0]
            count = struct.unpack_from("<H", data, pe + 6)[0]
            optional = struct.unpack_from("<H", data, pe + 20)[0]
            code = None
            for index in range(count):
                section = pe + 24 + optional + index * 40
                if data[section:section + 8].rstrip(b"\0") == b".text":
                    offset = struct.unpack_from("<I", data, section + 20)[0]
                    code = data[offset:offset + 6]
            assert code == b"\xb8\x2a\0\0\0\xc3", code
            print("Passed LLVM", mode, "fork=" + str(not flags), flush=True)
    # A partial installation must give an error rather than attempt unsafe dlopen.
    isolated = directory / "isolated"
    isolated.mkdir()
    copy = isolated / "bald"
    shutil.copy2(binary, copy)
    result = subprocess.run(list(map(str, [copy, *command])), env=environment,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 1, result.stderr
    assert "install it beside bald" in result.stderr, result.stderr
    result = subprocess.run(list(map(str, [copy, "--no-fork", "--threads=1", "--plugin", gold,
                                          "-e", "_start", llvm_obj, "-o", directory / "missing-gold"])),
                            env=environment, capture_output=True, text=True, timeout=60)
    assert result.returncode == 1, result.stderr
    assert "install it beside bald" in result.stderr, result.stderr
print("Static PIE, dynamic companion, GCC LTO, LLVMgold, LLVM full/thin LTO, fork completion and missing-host checks passed")
