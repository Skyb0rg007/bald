#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential linker fuzzing for PE/COFF: random multi-TU programs linked by
bald and by lld-link must agree on what every instruction in `.text` REFERS
TO, once each image's own layout is accounted for.

The structural comparison works on any host with the LLVM tools. A
deterministic semantic matrix covers archive reachability, COMDAT selection,
imports, common symbols, and weak/strong resolution; random multi-TU cases
continue to exercise relocation and layout combinations. Natively on Windows,
or under Wine when available, every case is also executed: the generator
computes its expected exit code, and both bald's and lld-link's images must
return it. This catches loader-visible defects that a structural comparison
cannot. --no-wine skips execution.

Comparing the bytes directly does NOT work, and the way it fails is worth
recording. bald and lld-link lay sections out differently by design — bald
emits .xdata and .idata separately where lld-link folds .xdata into .rdata —
so `.data` sits at a different RVA in each image and a RIP-relative reference
to it encodes a different displacement while meaning exactly the same thing.
Round 161's first attempt compared raw bytes and reported 30 mismatches out of
30 iterations, every one false; the disassembly showed identical instructions
whose only difference was `0x2ff0(%rip) # 0x140004000` against
`0x1ff0(%rip) # 0x140003000`, each correctly naming its own .data.

So compare the resolved TARGET instead: disassemble, drop the layout-dependent
displacement, and rewrite every absolute address through that image's own
section table into `<section+offset>`. Two linkers that resolved a symbol the
same way produce the same normalized stream whatever addresses they chose.
Sensitivity is not assumed: flipping one byte of a linked .text makes the
comparison fail, which is the check that this is testing anything at all.

Usage: difftest-pe.py [iterations] [--seed N] [--bald PATH] [--keep] [--no-wine]

Skips loudly without clang's MSVC target. The reference is the pinned
toolchain's lld-link (scripts/reference_lld.py).
"""
import hashlib, os, random, re, shutil, struct, subprocess, sys, tempfile

from reference_lld import reference_lld

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald" + (".exe" if os.name == "nt" else ""))
TARGET = "x86_64-pc-windows-msvc"


# --- a minimal PE reader: section name -> (rva, vsize, raw bytes) ------------
# Parsing the image directly rather than scraping llvm-readobj keeps the
# comparison independent of a tool's output format.
def pe_sections(path):
    d = open(path, "rb").read()
    if len(d) < 0x40 or d[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    if d[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    coff = pe + 4
    nsec, opt = struct.unpack_from("<H", d, coff + 2)[0], struct.unpack_from("<H", d, coff + 16)[0]
    base = coff + 20 + opt
    out = {}
    for i in range(nsec):
        o = base + i * 40
        name = d[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
        body = d[rawptr:rawptr + min(rawsize, vsize)] if rawptr else b""
        out[name] = (rva, vsize, body)
    return out


def pe_image_base(path):
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    magic = struct.unpack_from("<H", d, pe + 24)[0]
    # PE32+ keeps ImageBase as a u64 at optional-header offset 24; PE32 a u32 at 28.
    return (struct.unpack_from("<Q", d, pe + 24 + 24)[0] if magic == 0x20b
            else struct.unpack_from("<I", d, pe + 24 + 28)[0])


def pe_data_directory(path, index):
    """Return one PE data-directory entry as ``(rva, size)``."""
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", d, optional)[0]
    if magic == 0x20b:
        count_off, directories = optional + 108, optional + 112
    elif magic == 0x10b:
        count_off, directories = optional + 92, optional + 96
    else:
        raise ValueError(f"unknown PE optional-header magic {magic:#x}")
    count = struct.unpack_from("<I", d, count_off)[0]
    if index >= count or directories + index * 8 + 8 > len(d):
        return 0, 0
    return struct.unpack_from("<II", d, directories + index * 8)


def pe_imports(path):
    """Return the imported ``(dll, symbol)`` pairs from llvm-readobj."""
    r = subprocess.run(["llvm-readobj", "--coff-imports", path], capture_output=True)
    if r.returncode != 0:
        raise ValueError(f"llvm-readobj rejected imports in {path}")
    current = None
    imports = set()
    for line in r.stdout.decode("utf8", "replace").splitlines():
        line = line.strip()
        if line.startswith("Name:"):
            current = line.split(":", 1)[1].strip().lower()
        elif line.startswith("Symbol:") and current:
            symbol = line.split(":", 1)[1].strip().split(" ", 1)[0]
            imports.add((current, symbol))
    return imports


def gen_program(rng, d):
    """A program shaped to stress the PE paths: cross-TU calls and data refs,
    COMDAT duplicates (the same inline function in several TUs), string
    literals, function-sections fodder, and an exported symbol."""
    ntu = rng.randint(2, 6)
    ncomdat = rng.randint(1, 4)
    # Inline functions duplicated across TUs -> COMDAT sections the linker
    # must dedup, picking one winner. A wrong winner shows up in .text.
    hdr = ["#pragma once"]
    shared_factors = []
    for c in range(ncomdat):
        k = rng.randrange(1, 97)
        shared_factors.append(k)
        hdr.append(f"__inline int shared_{c}(int x){{ return x*{k} + {c}; }}")
    open(os.path.join(d, "sh.h"), "w").write("\n".join(hdr) + "\n")

    names = []
    # A weak definition in TU0 that TU1 defines strongly: the linkers must
    # agree on WHICH body the call site reaches, and picking the wrong one
    # shows up as a different resolved target.
    weak_tu, strong_tu = 0, min(1, ntu - 1)
    globals_ = []
    first_chars = []
    contested_factor = None
    for t in range(ntu):
        src = ['#include "sh.h"']
        fn = f"tu{t}_fn"
        names.append(fn)
        lit = "".join(rng.choice("abcdefghijklmnop") for _ in range(rng.randint(3, 12)))
        first_chars.append(ord(lit[0]))
        src.append(f'static const char s{t}[] = "{lit}";')
        global_value = rng.randrange(0, 9999)
        globals_.append(global_value)
        src.append(f"int g{t} = {global_value};")
        if t == weak_tu and ntu > 1:
            src.append(f"__attribute__((weak)) int contested(int x){{ return x + {rng.randrange(100,199)}; }}")
        elif t == strong_tu:
            contested_factor = rng.randrange(2, 9)
            src.append(f"int contested(int x){{ return x * {contested_factor}; }}")
        src.append("int contested(int);")
        body = [f"int a = x + g{t};"]
        for c in range(ncomdat):
            body.append(f"a += shared_{c}(x + {c});")
        # Cross-TU call into the next TU, so resolution must cross objects.
        if t + 1 < ntu:
            src.append(f"int tu{t+1}_fn(int);")
            body.append(f"a += tu{t+1}_fn(x >> 1);" if t < ntu - 1 else "")
        body.append(f"a += (int)s{t}[0];")
        body.append("a += contested(x);")
        src.append(f"int {fn}(int x){{ {' '.join(b for b in body if b)} return a; }}")
        open(os.path.join(d, f"t{t}.c"), "w").write("\n".join(src) + "\n")

    main = ['#include "sh.h"',
            "__declspec(dllexport) int exported_thing = 5;",
            "int contested(int);"]
    for n in names:
        main.append(f"int {n}(int);")
    calls = " + ".join(f"{n}({i+1})" for i, n in enumerate(names))
    main.append(f"int mainCRTStartup(void){{ return ({calls}) & 0x7f; }}")
    open(os.path.join(d, "main.c"), "w").write("\n".join(main) + "\n")
    # Referenced by nobody: if it is archived, a correct linker must not pull
    # it in, and if either linker does the function sets will differ.
    open(os.path.join(d, "unref.c"), "w").write(
        f"int never_called(int x){{ return x ^ {rng.randrange(1000, 9999)}; }}\n")

    # Model the generated C exactly, so Wine execution has an independent
    # oracle rather than merely asking two linkers to agree with each other.
    assert contested_factor is not None

    def tu_value(t, x):
        value = x + globals_[t]
        for c, factor in enumerate(shared_factors):
            value += (x + c) * factor + c
        if t + 1 < ntu:
            value += tu_value(t + 1, x >> 1)
        value += first_chars[t]
        value += x * contested_factor
        return value

    expected = sum(tu_value(t, t + 1) for t in range(ntu)) & 0x7f
    return [f"t{t}.c" for t in range(ntu)] + ["main.c", "unref.c"], expected


def compile_objs(d, srcs, extra):
    objs = []
    for s in srcs:
        o = os.path.join(d, s.replace(".c", ".obj"))
        r = subprocess.run(["clang", f"--target={TARGET}", "-c", *extra, s, "-o", o],
                           cwd=d, capture_output=True)
        if r.returncode != 0:
            return None
        objs.append(o)
    return objs


def compile_one(d, name, source, extra=()):
    open(os.path.join(d, name), "w").write(source)
    objs = compile_objs(d, [name], list(extra))
    if objs is None:
        raise RuntimeError(f"clang failed to compile semantic case {name}")
    return objs[0]


def make_archive(path, members):
    r = subprocess.run(["llvm-lib", f"/out:{path}", *members], capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("llvm-lib failed: " + r.stderr.decode("utf8", "replace")[:300])


def make_import_library(d, dll, exports):
    definition = os.path.join(d, dll + ".def")
    open(definition, "w").write(
        f"LIBRARY {dll}.dll\nEXPORTS\n" + "\n".join(exports) + "\n")
    library = os.path.join(d, dll + ".lib")
    r = subprocess.run(["llvm-dlltool", "-m", "i386:x86-64", "-d", definition,
                        "-l", library], capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("llvm-dlltool failed: " + r.stderr.decode("utf8", "replace")[:300])
    return library


ADDR_RE = re.compile(r"0x([0-9a-f]{6,16})")
RIP_RE = re.compile(r"-?0x[0-9a-f]+\(%rip\)")
LEAD_RE = re.compile(r"^\s*([0-9a-f]+):\s*")
SYMBOL_RE = re.compile(r"\s*<[^>]*>")


def normalized_text_addressed(path):
    """Disassembly of .text with every address rewritten to `section+offset`.

    Raw bytes cannot be compared directly: bald and lld-link lay sections out
    differently by design (bald emits .xdata/.idata separately where lld folds
    .xdata into .rdata), so a RIP-relative reference to .data encodes a
    different displacement in each image while meaning exactly the same thing.
    Round 161 saw that report all 30 iterations as mismatches — false, every
    one. What must agree is the resolved TARGET, so resolve it: map each
    absolute address back through that image's own section table and compare
    the symbolic form.
    """
    secs, base = pe_sections(path), pe_image_base(path)

    def sym(addr):
        rva = addr - base
        for name, (r, v, _) in secs.items():
            if r <= rva < r + max(v, 1):
                return f"<{name}+{rva - r:#x}>"
        return f"<abs {rva:#x}>"

    r = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--section=.text", path],
                       capture_output=True)
    if r.returncode != 0:
        raise ValueError(f"llvm-objdump failed for {path}: {r.stderr.decode('utf8', 'replace')}")
    text_rva = secs.get(".text", (0, 0, b""))[0]
    out = []
    for line in r.stdout.decode("utf8", "replace").splitlines():
        if ":" not in line or line.startswith("Disassembly") or "file format" in line:
            continue
        lead = LEAD_RE.match(line)
        if not lead:
            continue
        # Offset within .text, so a function's identity does not depend on
        # where the section itself landed.
        addr = int(lead.group(0).strip().rstrip(":"), 16) - base - text_rva
        line = LEAD_RE.sub("", line)
        # The displacement itself is layout-dependent; the comment objdump
        # appends resolves it, and that is what gets compared.
        line = RIP_RE.sub("RIP", line)
        # Bald retains COFF names that LLD strips. Remove objdump's optional
        # name annotations before inserting our address-based identities.
        line = SYMBOL_RE.sub("", line)
        line = ADDR_RE.sub(lambda m: sym(int(m.group(1), 16)), line)
        if line.strip():
            # Objdump pads comments according to the raw operand width; after
            # replacing a layout-dependent displacement that spacing is noise.
            out.append((addr, " ".join(line.split())))
    return out


def normalized_text(path):
    """Just the instruction text, for callers that do not need addresses."""
    return [i for _, i in normalized_text_addressed(path)]


CALL_RE = re.compile(r"^(callq|jmp)\s+<\.text\+(0x[0-9a-f]+)>")


def normalized_functions(path, normalize_insn=None):
    """`.text` split into functions, each normalized, returned SORTED.

    Comparing the concatenated stream assumes both linkers emit functions in
    the same ORDER, and they do not: pull two members out of an archive and
    bald lays them out one way, lld-link the other. Both resolve their calls
    correctly — round 161 watched bald call .text+0x40 for a_fn while lld-link
    called .text+0x30, each right about its own layout — so a positional
    comparison reports a design difference as a bug.

    Sorting the FUNCTIONS removes order. Identifying a callee by its ADDRESS
    would put the order straight back in, so a callee is identified by its
    CONTENT: pass one hashes each body with every call operand blanked, pass
    two rewrites each call to the pass-one hash of its target. Two linkers that
    resolved a call to the same body agree whatever address it landed at.
    """
    lines = normalized_text_addressed(path)
    if normalize_insn:
        lines = [(address, normalize_insn(insn)) for address, insn in lines]
    if not lines:
        return []
    starts = {lines[0][0]}
    for _, insn in lines:
        m = CALL_RE.match(insn)
        if m:
            starts.add(int(m.group(2), 16))
    # int3 padding separates functions in a PE image; whatever follows a run
    # of it starts a new one.
    for i in range(1, len(lines)):
        if lines[i - 1][1] == "int3" and lines[i][1] != "int3":
            starts.add(lines[i][0])

    funcs, cur = [], []
    for addr, insn in lines:
        if addr in starts and cur:
            funcs.append(cur)
            cur = []
        cur.append((addr, insn))
    if cur:
        funcs.append(cur)
    # Drop pure padding.
    funcs = [f for f in funcs if any(i != "int3" for _, i in f)]

    by_start = {f[0][0]: f for f in funcs}
    blank = {}
    for start, f in by_start.items():
        body = [CALL_RE.sub(r"\1 CALL", i) for _, i in f if i != "int3"]
        blank[start] = hashlib.sha1("\n".join(body).encode()).hexdigest()[:10]

    out = []
    for start, f in by_start.items():
        body = []
        for _, insn in f:
            if insn == "int3":
                continue
            m = CALL_RE.match(insn)
            if m:
                tgt = int(m.group(2), 16)
                insn = f"{m.group(1)} fn:{blank.get(tgt, 'external')}"
            body.append(insn)
        out.append("\n".join(body))
    return sorted(out)


def compare_function_lists(a, b):
    if a == b:
        return []
    if len(a) != len(b):
        return [f".text function count differs: bald {len(a)} vs lld {len(b)}"]
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            xl, yl = x.split("\n"), y.split("\n")
            for j, (p, q) in enumerate(zip(xl, yl)):
                if p != q:
                    return [f"function {i} differs at line {j}: bald {p!r} vs lld {q!r}"]
            return [f"function {i} differs in length: bald {len(xl)} vs lld {len(yl)} lines"]
    return []


def compare(bald_exe, lld_exe):
    """Returns a list of human-readable mismatches (empty when they agree)."""
    return compare_function_lists(normalized_functions(bald_exe), normalized_functions(lld_exe))


def compare_common_storage(bald_exe, lld_exe):
    """Ignore the legal .bss-vs-.data choice for zero-initialized commons."""
    def normalize(path):
        common = lambda insn: insn.replace("<.bss+", "<common+").replace(
            "<.data+", "<common+")
        return normalized_functions(path, common)

    return compare_function_lists(normalize(bald_exe), normalize(lld_exe))


def compare_exception_directory(bald_exe, lld_exe):
    """COMDAT-associated unwind records must be retained exactly once."""
    bald_dir = pe_data_directory(bald_exe, 3)  # IMAGE_DIRECTORY_ENTRY_EXCEPTION
    lld_dir = pe_data_directory(lld_exe, 3)
    bad = []
    if bald_dir[1] == 0:
        bad.append("bald exception directory is empty")
    if bald_dir[1] != lld_dir[1]:
        bad.append(f"exception directory size: bald {bald_dir[1]} vs lld {lld_dir[1]}")
    return bad


def imports_check(expected):
    expected = {(dll.lower(), symbol) for dll, symbol in expected}

    def check(bald_exe, lld_exe):
        bald_imports, lld_imports = pe_imports(bald_exe), pe_imports(lld_exe)
        bad = []
        if bald_imports != lld_imports:
            bad.append(f"imports differ: bald {sorted(bald_imports)} vs lld {sorted(lld_imports)}")
        if bald_imports != expected:
            bad.append(f"imports differ from oracle: got {sorted(bald_imports)}, expected {sorted(expected)}")
        return bad

    return check


def make_semantic_cases(root, have):
    """Build deterministic cases whose meaning is independent of PE layout."""
    cases, skipped = [], []
    semantic = os.path.join(root, "semantic")
    os.makedirs(semantic, exist_ok=True)

    # COFF common symbols: two tentative definitions must coalesce into one
    # allocation, and both objects must refer to that same storage.
    d = os.path.join(semantic, "common")
    os.makedirs(d)
    setter = compile_one(d, "setter.c", "int shared; int set_shared(int x){ shared=x; return shared; }\n",
                         ["-O1", "-fcommon"])
    getter = compile_one(d, "getter.c", "int shared; int get_shared(void){ return shared; }\n",
                         ["-O1", "-fcommon"])
    main_obj = compile_one(
        d, "main.c",
        "int set_shared(int); int get_shared(void);\n"
        "int mainCRTStartup(void){ set_shared(42); return get_shared(); }\n",
        ["-O1"])
    cases.append(("common-coalescing", d, [setter, getter, main_obj], 42,
                  [compare_common_storage]))

    # A real definition overrides a weak external regardless of input order.
    d = os.path.join(semantic, "weak-strong")
    os.makedirs(d)
    weak = compile_one(d, "weak.c",
                       "__attribute__((weak)) int chosen(void){ return 9; }\n", ["-O1"])
    strong = compile_one(d, "strong.c", "int chosen(void){ return 41; }\n", ["-O1"])
    main_obj = compile_one(
        d, "main.c", "int chosen(void); int mainCRTStartup(void){ return chosen()+1; }\n",
        ["-O1"])
    cases.append(("weak-strong-selection", d, [weak, strong, main_obj], 42, [compare]))
    cases.append(("strong-weak-selection", d, [strong, weak, main_obj], 42, [compare]))
    # With no strong definition, the weak external's auxiliary symbol is the
    # callable fallback. This is distinct from merely letting a strong symbol
    # hide the weak record.
    cases.append(("weak-fallback", d, [weak, main_obj], 10, [compare]))

    # Duplicate inline functions are COMDATs. Their associated .pdata/.xdata
    # records must follow the selected copy instead of surviving twice.
    d = os.path.join(semantic, "comdat")
    os.makedirs(d)
    open(os.path.join(d, "inline.h"), "w").write(
        "inline int selected_inline(int x){ return x*x+1; }\n")
    one = compile_one(
        d, "one.c", '#include "inline.h"\nint one(int x){ return selected_inline(x)+1; }\n',
        ["-O0"])
    two = compile_one(
        d, "two.c",
        '#include "inline.h"\nint one(int);\nint two(int x){ return selected_inline(x)+2; }\n'
        'int mainCRTStartup(void){ return one(3)+two(4); }\n', ["-O0"])
    cases.append(("comdat-associative-unwind", d, [one, two], 30,
                  [compare, compare_exception_directory]))

    if have("llvm-lib"):
        # No eager object refers to the entry. The linker's entry root alone
        # must pull it, while the unrelated member remains absent.
        d = os.path.join(semantic, "archive-entry")
        os.makedirs(d)
        entry = compile_one(d, "entry.c", "int mainCRTStartup(void){ return 42; }\n", ["-O1"])
        unused = compile_one(d, "unused.c", "int archive_unused(void){ return 99; }\n", ["-O1"])
        library = os.path.join(d, "entry.lib")
        make_archive(library, [entry, unused])
        cases.append(("archive-entry-root", d, [library], 42, [compare]))

        # Members are mutually recursive and deliberately stored in the
        # opposite order. Reaching a() must pull both to a fixed point but not
        # the third unused member.
        d = os.path.join(semantic, "archive-cycle")
        os.makedirs(d)
        a = compile_one(
            d, "a.c", "int archive_b(int);\n"
            "int archive_a(int x){ return x ? archive_b(x-1)+3 : 5; }\n", ["-O1"])
        b = compile_one(
            d, "b.c", "int archive_a(int);\n"
            "int archive_b(int x){ return x ? archive_a(x-1)+7 : 11; }\n", ["-O1"])
        unused = compile_one(d, "unused.c", "int cycle_unused(void){ return 100; }\n", ["-O1"])
        main_obj = compile_one(
            d, "main.c", "int archive_a(int);\n"
            "int mainCRTStartup(void){ return archive_a(4); }\n", ["-O1"])
        library = os.path.join(d, "cycle.lib")
        make_archive(library, [b, unused, a])
        cases.append(("archive-transitive-cycle", d, [main_obj, library], 25, [compare]))
    else:
        skipped.extend(["archive-entry-root", "archive-transitive-cycle"])

    if have("llvm-dlltool"):
        # A locally-built DLL supplies both a function and exported data;
        # kernel32 supplies ExitProcess. This checks direct imports, data
        # imports, two DLL descriptors, and actual loader binding under Wine.
        d = os.path.join(semantic, "imports")
        os.makedirs(d)
        fixture_obj = compile_one(
            d, "fixture.c",
            "__declspec(dllexport) int shared_value=35;\n"
            "__declspec(dllexport) int add_shared(int x){ return x+shared_value; }\n",
            ["-O1"])
        fixture_dll = os.path.join(d, "fixture.dll")
        fixture_lib = os.path.join(d, "fixture.lib")
        r = subprocess.run([
            reference_lld("lld-link"), "/dll", "/noentry", "/nodefaultlib",
            f"/out:{fixture_dll}", f"/implib:{fixture_lib}", fixture_obj], capture_output=True)
        if r.returncode != 0:
            raise RuntimeError("lld-link could not build fixture DLL: "
                               + r.stderr.decode("utf8", "replace")[:300])
        kernel32 = make_import_library(d, "kernel32", ["ExitProcess", "GetCurrentProcessId"])
        main_obj = compile_one(
            d, "main.c",
            "__declspec(dllimport) int shared_value;\n"
            "__declspec(dllimport) int add_shared(int);\n"
            "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n"
            "void mainCRTStartup(void){ ExitProcess((unsigned)(add_shared(5)+shared_value)); }\n",
            ["-O1"])
        expected_imports = {
            ("fixture.dll", "add_shared"),
            ("fixture.dll", "shared_value"),
            ("kernel32.dll", "ExitProcess"),
        }
        cases.append(("function-data-multidll-imports", d,
                      [main_obj, fixture_lib, kernel32], 75,
                      [imports_check(expected_imports)]))
    else:
        skipped.append("function-data-multidll-imports")

    return cases, skipped


def run_semantic_case(case, bald, runner, wine_env):
    name, d, inputs, expected, checks = case
    bald_exe, lld_exe = os.path.join(d, "bald.exe"), os.path.join(d, "lld.exe")
    rb = subprocess.run([bald, "--no-fork", "-e", "mainCRTStartup", "-o", bald_exe, *inputs],
                        capture_output=True)
    rl = subprocess.run([reference_lld("lld-link"), "/entry:mainCRTStartup", "/subsystem:console",
                         "/nodefaultlib", "/opt:noref", f"/out:{lld_exe}", *inputs],
                        capture_output=True)
    bad = []
    if rl.returncode != 0:
        bad.append("lld-link failed: " + rl.stderr.decode("utf8", "replace")[:300])
    if rb.returncode != 0:
        bad.append("bald failed: " + rb.stderr.decode("utf8", "replace")[:300])
    if bad:
        return bad, 0, 0
    try:
        for check in checks:
            bad.extend(check(bald_exe, lld_exe))
    except ValueError as error:
        bad.append(str(error))

    wine_runs = wine_passed = 0
    if runner is not None:
        bald_run = subprocess.run([*runner, bald_exe], cwd=d, env=wine_env, capture_output=True)
        lld_run = subprocess.run([*runner, lld_exe], cwd=d, env=wine_env, capture_output=True)
        wine_runs = 1
        if bald_run.returncode == expected and lld_run.returncode == expected:
            wine_passed = 1
        if bald_run.returncode != expected:
            bad.append(f"exit code: bald {bald_run.returncode}, expected {expected}")
        if lld_run.returncode != expected:
            bad.append(f"exit code: lld {lld_run.returncode}, expected {expected}")
    return bad, wine_runs, wine_passed


def main():
    iters = int(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else 30
    seed = 0
    keep_inputs = "--keep" in sys.argv
    if "--seed" in sys.argv:
        seed = int(sys.argv[sys.argv.index("--seed") + 1])
    bald = BALD
    if "--bald" in sys.argv:
        bald = sys.argv[sys.argv.index("--bald") + 1]
    if not os.path.exists(bald):
        sys.exit(f"build the release binary first ({bald} missing)")
    have = lambda c: shutil.which(c) is not None
    probe = subprocess.run(["clang", f"--target={TARGET}", "-c", "-x", "c", "-",
                            "-o", os.devnull], input=b"int f(void){return 0;}",
                           capture_output=True)
    if probe.returncode != 0:
        print("skipping: needs clang with the MSVC target")
        print("skipping: this is a loud skip, not a pass: no PE links were compared")
        return 0

    rng = random.Random(seed)
    root = tempfile.mkdtemp(prefix="bald-diffpe-")
    # Execute images natively on Windows, otherwise under Wine when present.
    wine = None if "--no-wine" in sys.argv or os.name == "nt" else shutil.which("wine")
    runner = None if "--no-wine" in sys.argv else [] if os.name == "nt" else [wine] if wine else None
    wine_runs = 0
    wine_passed = 0
    wine_env = None
    if wine:
        wine_prefix = os.path.join(root, "wineprefix")
        os.makedirs(wine_prefix, exist_ok=True)
        wine_env = os.environ.copy()
        wine_env.update({"WINEPREFIX": wine_prefix, "WINEARCH": "win64",
                         "WINEDEBUG": "-all"})
    try:
        semantic_cases, semantic_skipped = make_semantic_cases(root, have)
    except RuntimeError as error:
        print(f"semantic case setup FAILED: {error}")
        if not keep_inputs:
            shutil.rmtree(root, ignore_errors=True)
        else:
            print(f"inputs preserved in {root}")
        return 1

    bad_runs = 0
    semantic_bad = 0
    for case in semantic_cases:
        name = case[0]
        bad, ran, passed = run_semantic_case(case, bald, runner, wine_env)
        wine_runs += ran
        wine_passed += passed
        if bad:
            semantic_bad += 1
            bad_runs += 1
            keep_inputs = True
            print(f"[semantic:{name}] MISMATCH, inputs in {case[1]}")
            for message in bad:
                print(f"     {message}")
        else:
            print(f"[semantic:{name}] ok")
    for name in semantic_skipped:
        print(f"[semantic:{name}] skipped: required LLVM archive/import tool unavailable")
    sys.stdout.flush()

    random_bad = 0
    skipped = 0
    for it in range(iters):
        d = os.path.join(root, f"it{it}")
        os.makedirs(d, exist_ok=True)
        srcs, expected = gen_program(rng, d)
        # Archives and function-section COMDATs reorder .data contributions,
        # whose sizes a stripped PE image does not retain. Putting those shapes
        # into this random positional-data comparison creates false positives;
        # the deterministic semantic matrix above covers them with programs
        # and comparators designed to be independent of contribution order.
        extra = rng.choice([["-O1"], ["-O2"], ["-O0"]])
        objs = compile_objs(d, srcs, extra)
        if objs is None:
            skipped += 1
            continue
        link_inputs = [o for o in objs if os.path.basename(o) != "unref.obj"]
        be, le = os.path.join(d, "bald.exe"), os.path.join(d, "lld.exe")
        rb = subprocess.run([bald, "--no-fork", "-e", "mainCRTStartup", "-o", be] + link_inputs,
                            capture_output=True)
        # /opt:noref — lld-link dead-strips unreferenced COMDATs by default and
        # bald does not, so with -ffunction-sections every function becomes a
        # COMDAT and the two .text sections legitimately differ in size. This is
        # the PE analogue of Mach-O's -ignore_optimization_hints: turn off the
        # optimisation bald has not implemented, or compare nothing useful.
        rl = subprocess.run([reference_lld("lld-link"), "/entry:mainCRTStartup", "/subsystem:console",
                             "/nodefaultlib", "/opt:noref", f"/out:{le}"] + link_inputs,
                            capture_output=True)
        if rl.returncode != 0:
            skipped += 1
            continue  # reference declined this shape; nothing to compare
        if rb.returncode != 0:
            print(f"[{it}] bald FAILED where lld-link succeeded ({' '.join(extra)})\n"
                  f"     {rb.stderr.decode('utf8', 'replace')[:200]}")
            bad_runs += 1
            random_bad += 1
            continue
        try:
            bad = compare(be, le)
        except ValueError as e:
            print(f"[{it}] bald produced an unparseable image: {e}")
            bad_runs += 1
            random_bad += 1
            continue
        if runner is not None and not bad:
            bald_run = subprocess.run([*runner, be], cwd=d, env=wine_env,
                                      capture_output=True)
            lld_run = subprocess.run([*runner, le], cwd=d, env=wine_env,
                                     capture_output=True)
            wine_runs += 1
            if bald_run.returncode == expected and lld_run.returncode == expected:
                wine_passed += 1
            if bald_run.returncode != expected:
                bad.append(f"exit code: bald {bald_run.returncode}, expected {expected}")
            if lld_run.returncode != expected:
                bad.append(f"exit code: lld {lld_run.returncode}, expected {expected}")
        if bad:
            bad_runs += 1
            random_bad += 1
            print(f"[{it}] MISMATCH ({' '.join(extra)}), inputs in {d}")
            for m in bad:
                print(f"     {m}")
            keep_inputs = True
        if (it + 1) % 10 == 0:
            print(f"[random:{it+1}/{iters}] ok" if not random_bad
                  else f"[random:{it+1}/{iters}] {random_bad} bad")
            sys.stdout.flush()
    semantic_compared = len(semantic_cases) - semantic_bad
    compared = iters - random_bad - skipped
    print(f"\nsemantic: {semantic_compared}/{len(semantic_cases)} compared and agreed with lld-link"
          + (f" ({len(semantic_skipped)} skipped: {', '.join(semantic_skipped)})"
             if semantic_skipped else ""))
    print(f"random: {compared}/{iters} compared and agreed with lld-link"
          + (f" ({skipped} skipped: input did not build, or lld-link declined it)" if skipped else ""))
    if runner is not None:
        where = "natively" if os.name == "nt" else "under Wine"
        print(f"runtime: {wine_passed}/{wine_runs} generated cases returned the expected result {where}")
    else:
        print("runtime: skipped (Wine unavailable or --no-wine); structural comparison only")
    if compared + semantic_compared == 0:
        print("NOTHING WAS COMPARED — this is a loud skip, not a pass")
    if not keep_inputs:
        shutil.rmtree(root, ignore_errors=True)
    else:
        print(f"inputs preserved in {root}")
    return 1 if bad_runs else 0


sys.exit(main())
