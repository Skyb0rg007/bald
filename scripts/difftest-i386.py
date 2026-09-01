#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Randomized i386 differential testing against GNU ld.bfd.

The same ELF32 objects are linked by bald and ld, then both programs run on
the host's IA-32 compatibility layer. Cases alternate ordinary and PIC code
so R_386_32/PC32 and GOT/GOTOFF/GOTPC paths all stay exercised. A staged -r
case checks both linkers can consume each other's partial object.

Usage: scripts/difftest-i386.py [CASES] [--bald PATH] [--seed N]
"""

import argparse
import os
import random
import shutil
import subprocess
import sys
import tempfile


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BALD = os.path.join(ROOT, "target", "release", "bald")


def checked(argv, cwd, what):
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"{what} failed ({result.returncode}): {' '.join(argv)}\n{result.stderr[-2000:]}"
        )
    return result


def available(bald):
    missing = [tool for tool in ("cc", "ld", "readelf") if shutil.which(tool) is None]
    if not os.path.isfile(bald):
        missing.append(bald)
    if missing:
        print(f"skipping: i386 differential tools missing: {', '.join(missing)}")
        return False
    with tempfile.TemporaryDirectory() as directory:
        source = os.path.join(directory, "probe.c")
        obj = os.path.join(directory, "probe.o")
        exe = os.path.join(directory, "probe")
        with open(source, "w", encoding="utf-8") as stream:
            stream.write(
                "void _start(void){__asm__ volatile(\"mov $1,%eax; xor %ebx,%ebx; int $0x80\");}\n"
            )
        compile_result = subprocess.run(
            ["cc", "-m32", "-ffreestanding", "-fno-pic", "-c", source, "-o", obj],
            capture_output=True,
        )
        if compile_result.returncode != 0:
            print("skipping: cc cannot produce i386 objects")
            return False
        link_result = subprocess.run(
            ["ld", "-m", "elf_i386", "-e", "_start", "-o", exe, obj], capture_output=True
        )
        if link_result.returncode != 0:
            print("skipping: ld cannot produce i386 executables")
            return False
        try:
            run = subprocess.run([exe], capture_output=True, timeout=5)
        except OSError:
            print("skipping: host kernel has no IA-32 execution support")
            return False
        if run.returncode != 0:
            print("skipping: host kernel cannot execute the i386 probe")
            return False
    return True


def compile_case(directory, index, rng, pic):
    values = [rng.randrange(-200, 201) for _ in range(5)]
    multiplier = rng.randrange(1, 12)
    bias = rng.randrange(-80, 81)
    start = os.path.join(directory, f"start-{index}.c")
    body = os.path.join(directory, f"body-{index}.c")
    with open(start, "w", encoding="utf-8") as stream:
        stream.write(
            "extern int calculate(int);\n"
            "void _start(void) {\n"
            f"  int result = calculate({index + 3}) & 255;\n"
            "  __asm__ volatile(\"mov $1,%%eax; mov %0,%%ebx; int $0x80\" :: \"r\"(result) : \"eax\", \"ebx\");\n"
            "  __builtin_unreachable();\n"
            "}\n"
        )
    with open(body, "w", encoding="utf-8") as stream:
        stream.write(
            f"int values[5] = {{{','.join(map(str, values))}}};\n"
            f"int bias = {bias};\n"
            f"static __attribute__((noinline)) int transform(int x) {{ return x * {multiplier} + bias; }}\n"
            "int (*transform_ptr)(int) = transform;\n"
            "int calculate(int x) { return transform_ptr(x) + values[x % 5]; }\n"
        )
    common = [
        "cc",
        "-m32",
        "-O2",
        "-ffreestanding",
        "-fno-asynchronous-unwind-tables",
        "-fno-stack-protector",
    ]
    mode = ["-fPIC"] if pic else ["-fno-pic"]
    objects = []
    for source in (start, body):
        obj = source[:-2] + ".o"
        checked([*common, *mode, "-c", source, "-o", obj], directory, "i386 compile")
        objects.append(obj)
    expected = (values[(index + 3) % 5] + (index + 3) * multiplier + bias) & 255
    return objects, expected


def link_pair(directory, bald, tag, objects):
    ours = os.path.join(directory, f"{tag}.bald")
    reference = os.path.join(directory, f"{tag}.bfd")
    checked(
        [bald, "--no-fork", "-m", "elf_i386", "-e", "_start", "-o", ours, *objects],
        directory,
        "bald i386 link",
    )
    checked(
        ["ld", "-m", "elf_i386", "-e", "_start", "-o", reference, *objects],
        directory,
        "bfd i386 link",
    )
    for output in (ours, reference):
        header = checked(["readelf", "-hW", output], directory, "readelf").stdout
        if "ELF32" not in header or "Intel 80386" not in header:
            raise RuntimeError(f"{output} is not an i386 ELF32 image\n{header}")
    return ours, reference


def run_expected(path, expected):
    result = subprocess.run([path], capture_output=True, timeout=5)
    if result.returncode != expected:
        raise RuntimeError(
            f"{os.path.basename(path)} returned {result.returncode}, expected {expected}; "
            f"stderr={result.stderr[-500:]!r}"
        )


def partial_interop(directory, bald, objects, expected):
    partials = []
    for linker, command in (
        ("bald", [bald, "--no-fork", "-m", "elf_i386", "-r"]),
        ("bfd", ["ld", "-m", "elf_i386", "-r"]),
    ):
        partial = os.path.join(directory, f"partial.{linker}.o")
        checked([*command, "-o", partial, *objects], directory, f"{linker} partial link")
        partials.append(partial)
    for partial in partials:
        for linker, command in (
            ("bald", [bald, "--no-fork", "-m", "elf_i386"]),
            ("bfd", ["ld", "-m", "elf_i386"]),
        ):
            output = f"{partial}.{linker}"
            checked([*command, "-e", "_start", "-o", output, partial], directory, "partial final link")
            run_expected(output, expected)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cases", nargs="?", type=int, default=100)
    parser.add_argument("--bald", default=DEFAULT_BALD)
    parser.add_argument("--seed", type=int, default=0x386B_A1D)
    parser.add_argument("--keep", action="store_true", help="retain the generated corpus")
    args = parser.parse_args()
    if not available(args.bald):
        return 0
    rng = random.Random(args.seed)
    temporary = tempfile.TemporaryDirectory(prefix="bald-i386-diff-")
    directory = temporary.name
    try:
        first = None
        for index in range(args.cases):
            objects, expected = compile_case(directory, index, rng, pic=index % 2 == 1)
            ours, reference = link_pair(directory, args.bald, f"case-{index}", objects)
            run_expected(ours, expected)
            run_expected(reference, expected)
            if first is None:
                first = (objects, expected)
        if first is not None:
            partial_interop(directory, args.bald, *first)
    except Exception:
        if args.keep:
            print(f"retained failing corpus: {directory}", file=sys.stderr)
            temporary._finalizer.detach()
        raise
    if args.keep:
        print(f"retained corpus: {directory}")
        temporary._finalizer.detach()
    else:
        temporary.cleanup()
    print(f"i386 differential: {args.cases}/{args.cases} randomized + partial interop passed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
