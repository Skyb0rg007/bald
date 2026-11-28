#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Incremental-edit fuzzer for Bald's PE `/incremental` relinks.

Generates a small random CRT-free C/C++ program of several translation
units, then applies random edits one at a time. After each edit it
recompiles what changed, relinks with Bald `/incremental` through the relink
cache (the patch path), links the same inputs from scratch with
BALD_CACHE=0, and runs both images under scripts/pe-emulate.py: the patched
image at its preferred base and again relocated. Any difference in what the
programs print, their exit codes or faults, or in the images' imports,
exports, TLS callbacks and sections, is a finding. Each finding keeps its
sources, objects and images in WORK/findings/ with a REPRO.txt.

Edit kinds: function constants and calls, globals, inline functions and
selectany variables in the shared header (and #define values there, which
rebuild every unit that includes it), string literals, TLS variables and
callbacks, static constructors (C++ objects and C .CRT$XCU entries),
imports, weak definitions and their strong overrides, function tables,
adding and removing functions, and moving or deleting the only provider of
a selectany COMDAT. An edit both links refuse is undone.

    scripts/fuzz-pe-relink-behavior.py [--bald BALD] [--arch x64|arm64|i386]
        [--seed N] [--seeds N] [--steps N] [--seconds S] [--work DIR] [--keep]

Needs clang, llvm-dlltool and a Bald binary that reads the test hooks
(default target/ci-test/bald, which `cargo test` or
`cargo build --profile ci-test -p bald --features test-hooks` builds).
"""
import argparse
import copy
import hashlib
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_support import load_script  # noqa: E402

emulator = load_script("pe-emulate.py", "pe_emulate")

ROOT = Path(__file__).resolve().parent.parent
ARCHES = {
    "x64": dict(triple="x86_64-pc-windows-msvc", dlltool="i386:x86-64"),
    "arm64": dict(triple="aarch64-pc-windows-msvc", dlltool="arm64"),
    "i386": dict(triple="i686-pc-windows-msvc", dlltool="i386"),
}
# key -> (dll, name, stdcall argument bytes or None for cdecl, declaration, use)
IMPORTS = {
    "pid": ("kernel32", "GetCurrentProcessId", 0, "unsigned __stdcall GetCurrentProcessId(void)",
            "(int)GetCurrentProcessId()"),
    "tid": ("kernel32", "GetCurrentThreadId", 0, "unsigned __stdcall GetCurrentThreadId(void)",
            "(int)GetCurrentThreadId()"),
    "tick": ("kernel32", "GetTickCount", 0, "unsigned __stdcall GetTickCount(void)", "(int)GetTickCount()"),
    "lstrlen": ("kernel32", "lstrlenA", 4, "int __stdcall lstrlenA(const char *)", 'lstrlenA("import")'),
    "strlen": ("msvcrt", "strlen", None, "__SIZE_TYPE__ strlen(const char *)", '(int)strlen("abcde")'),
    "abs": ("msvcrt", "abs", None, "int abs(int)", "abs(-7)"),
    "strcmp": ("msvcrt", "strcmp", None, "int strcmp(const char *, const char *)", 'strcmp("ab", "ac")'),
}
RUNTIME = [("kernel32", "ExitProcess", 4), ("msvcrt", "printf", None)]
OPT_LEVELS = ["-O0", "-O1", "-O2", "-Os"]
WORDS = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "theta", "kappa", "lambda", "omega"]


def value(rng):
    return rng.randrange(1, 1000)


class Program:
    """The generated program's model; `sources` renders it."""

    def __init__(self, rng):
        self.rng = rng
        self.next_id = 0
        self.header = {"defines": {}, "inlines": {}, "selectany": {}}
        self.units = []
        self.weak = {}
        self.comdats = {}  # name -> {"unit": index, "value": v}
        for _ in range(rng.randrange(2, 5)):
            self.header["defines"][self.fresh("HDR")] = value(rng)
        for _ in range(rng.randrange(1, 3)):
            self.header["inlines"][self.fresh("inl")] = (value(rng), value(rng))
        for _ in range(rng.randrange(1, 3)):
            self.header["selectany"][self.fresh("sel")] = value(rng)
        for index in range(rng.randrange(2, 5)):
            self.units.append({
                "name": f"u{index}",
                "lang": rng.choice(["c", "cpp"]),
                "opt": rng.choice(OPT_LEVELS),
                "includes": rng.random() < 0.75,
                "dllimport": rng.random() < 0.5,
                "funcs": [], "globals": {}, "tls": {}, "tls_callbacks": [], "ctors": [],
                "table": None,
            })
        for unit in range(len(self.units)):
            for _ in range(rng.randrange(1, 4)):
                self.add_func(unit)
            for _ in range(rng.randrange(0, 3)):
                self.units[unit]["globals"][self.fresh("g")] = value(rng)
        for _ in range(rng.randrange(1, 3)):
            self.add_weak()
        for _ in range(rng.randrange(0, 3)):
            self.comdats[self.fresh("cd")] = {"unit": rng.randrange(len(self.units)), "value": value(rng)}
        for _ in range(12):
            self.enrich()

    def fresh(self, prefix):
        self.next_id += 1
        return f"{prefix}{self.next_id}"

    def funcs(self):
        return [(index, func) for index, unit in enumerate(self.units) for func in unit["funcs"]]

    def add_func(self, unit):
        name = self.fresh(f"f{unit}_")
        self.units[unit]["funcs"].append({
            "name": name, "id": self.next_id, "const": value(self.rng), "calls": [], "globals": [],
            "header": [], "tls": [], "strings": [], "imports": [], "comdats": [], "weak": [],
        })
        return name

    def add_weak(self):
        units = len(self.units)
        default = self.rng.randrange(units)
        strong = self.rng.choice([None] + [u for u in range(units) if u != default])
        self.weak[self.fresh("w")] = {"default_unit": default, "default": value(self.rng),
                                      "strong_unit": strong, "strong": value(self.rng)}

    def enrich(self):
        """Give a random function a random use."""
        unit, func = self.rng.choice(self.funcs())
        choice = self.rng.randrange(9)
        if choice == 0:
            callees = [f["name"] for _, f in self.funcs() if f["id"] < func["id"]]
            if callees:
                func["calls"].append(self.rng.choice(callees))
        elif choice == 1:
            names = [g for u in self.units for g in u["globals"]]
            if names:
                func["globals"].append(self.rng.choice(names))
        elif choice == 2 and self.units[unit]["includes"]:
            items = [n for kind in ("defines", "inlines", "selectany") for n in self.header[kind]]
            if items:
                func["header"].append(self.rng.choice(items))
        elif choice == 3:
            func["strings"].append(" ".join(self.rng.sample(WORDS, 2)))
        elif choice == 4:
            func["imports"].append(self.rng.choice(sorted(IMPORTS)))
        elif choice == 5 and self.comdats:
            func["comdats"].append(self.rng.choice(sorted(self.comdats)))
        elif choice == 6 and self.weak:
            func["weak"].append(self.rng.choice(sorted(self.weak)))
        elif choice == 7:
            tls = self.units[unit]["tls"]
            if not tls or self.rng.random() < 0.3:
                tls[self.fresh("t")] = self.rng.choice([0, value(self.rng)])
            func["tls"].append(self.rng.choice(sorted(tls)))
        else:
            self.units[unit]["ctors"].append(value(self.rng))

    # Rendering.
    def sources(self):
        files = {"shared.h": self.render_header(), "main.c": self.render_hub()}
        for index, unit in enumerate(self.units):
            files[f"{unit['name']}.{unit['lang']}"] = self.render_unit(index)
        return files

    def render_header(self):
        lines = ["#pragma once", "#ifdef __cplusplus", "#define INL inline", "#else",
                 "#define INL static inline", "#endif"]
        lines += [f"#define {name} {v}" for name, v in sorted(self.header["defines"].items())]
        lines += [f"INL __declspec(noinline) int {name}(int x) {{ return x * {m} + {a}; }}"
                  for name, (m, a) in sorted(self.header["inlines"].items())]
        lines += [f"__declspec(selectany) int {name} = {v};"
                  for name, v in sorted(self.header["selectany"].items())]
        return "\n".join(lines) + "\n"

    def render_unit(self, index):
        unit = self.units[index]
        cpp = unit["lang"] == "cpp"
        lines = []
        if unit["includes"]:
            lines.append('#include "shared.h"')
        lines += ["#pragma section(\".CRT$XCU\", read)", "#pragma section(\".CRT$XLB\", read)"]
        if cpp:
            lines.append('extern "C" {')
        lines.append("extern int ctor_logs[], tls_cb_log;")
        lines.append("__declspec(dllimport) int printf(const char *, ...);")
        own = {f["name"] for f in unit["funcs"]}
        used = {k: set() for k in ("calls", "globals", "imports", "comdats", "weak")}
        for func in unit["funcs"]:
            for kind in used:
                used[kind].update(func[kind])
        if unit["table"]:
            used["calls"].update(unit["table"])
        for name in sorted(used["calls"] - own):
            lines.append(f"int {name}(void);")
        for name in sorted(used["globals"] - set(unit["globals"])):
            lines.append(f"extern int {name};")
        for key in sorted(used["imports"]):
            declspec = "__declspec(dllimport) " if unit["dllimport"] else ""
            lines.append(f"{declspec}{IMPORTS[key][3]};")
        for name in sorted(used["comdats"]):
            if self.comdats[name]["unit"] != index:
                lines.append(f"extern int {name};")
        for name, comdat in sorted(self.comdats.items()):
            if comdat["unit"] == index:
                lines.append(f"__declspec(selectany) int {name} = {comdat['value']};")
        for name in sorted(used["weak"]):
            lines.append(f"int {name}(void);")
        for name, weak in sorted(self.weak.items()):
            if weak["default_unit"] == index:
                lines.append(f"__attribute__((weak)) int {name}(void) {{ return {weak['default']}; }}")
            if weak["strong_unit"] == index:
                lines.append(f"int {name}(void) {{ return {weak['strong']}; }}")
        for name, v in sorted(unit["globals"].items()):
            lines.append(f"int {name} = {v};")
        for name, v in sorted(unit["tls"].items()):
            lines.append(f"__declspec(thread) int {name}" + (f" = {v};" if v else ";"))
        lines.append("static int shash(const char *s) { int h = 0; while (*s) h = h * 31 + *s++; return h; }")
        for func in unit["funcs"]:
            lines.append(f"int {func['name']}(void);")
        for func in unit["funcs"]:
            body = [f"int r = {func['const']};"]
            body += [f"r = r * 33 + {callee}();" for callee in func["calls"]]
            body += [f"r ^= {g}++;" for g in func["globals"]]
            for item in func["header"]:
                if item in self.header["inlines"]:
                    body.append(f"r += {item}(r & 255);")
                else:
                    body.append(f"r += {item};")
            body += [f"r += ++{t};" for t in func["tls"]]
            body += [f"r = r * 7 + shash(\"{s}\");" for s in func["strings"]]
            body += [f"r += {IMPORTS[k][4]};" for k in func["imports"]]
            body += [f"r += {c};" for c in func["comdats"]]
            body += [f"r += {w}();" for w in func["weak"]]
            lines.append(f"int {func['name']}(void) {{ " + " ".join(body) + " return r; }")
        if unit["table"] is not None:
            entries = ", ".join(unit["table"]) or "0"
            lines.append(f"int (*const tab_{unit['name']}[])(void) = {{ {entries} }};")
            lines.append(f"int tab_{unit['name']}_call(void) {{ int r = 0; for (unsigned i = 0; i < "
                         f"sizeof tab_{unit['name']} / sizeof *tab_{unit['name']}; i++) "
                         f"if (tab_{unit['name']}[i]) r = r * 7 + tab_{unit['name']}[i](); return r; }}")
        for i, v in enumerate(unit["tls_callbacks"]):
            name = f"tlscb_{unit['name']}_{i}"
            lines.append(f"static void __stdcall {name}(void *h, unsigned long reason, void *r) {{ "
                         f"tls_cb_log = tls_cb_log * 7 + {v} + (int)reason; }}")
            lines.append(f"__attribute__((used)) __declspec(allocate(\".CRT$XLB\")) void (__stdcall *{name}_p)"
                         f"(void *, unsigned long, void *) = {name};")
        for i, v in enumerate(unit["ctors"]):
            name = f"ctor_{unit['name']}_{i}"
            if cpp:
                lines.append(f"}} struct {name}_t {{ {name}_t() {{ ctor_logs[{index}] = ctor_logs[{index}] * 131 + {v}; }} }}; "
                             f"static {name}_t {name}; extern \"C\" {{")
            else:
                lines.append(f"static void {name}(void) {{ ctor_logs[{index}] = ctor_logs[{index}] * 131 + {v}; }}")
                lines.append(f"__attribute__((used)) __declspec(allocate(\".CRT$XCU\")) void (*{name}_p)(void) = {name};")
        if cpp:
            lines.append("}")
        return "\n".join(lines) + "\n"

    def render_hub(self):
        lines = [
            "typedef void (*PVFV)(void);",
            "typedef void (__stdcall *TLSCB)(void *, unsigned long, void *);",
            "__declspec(dllimport) int printf(const char *, ...);",
            "__declspec(dllimport) void __stdcall ExitProcess(unsigned);",
            '#pragma section(".CRT$XCA", read)', '#pragma section(".CRT$XCZ", read)',
            '#pragma section(".CRT$XLA", read)', '#pragma section(".CRT$XLB", read)',
            '#pragma section(".CRT$XLZ", read)', '#pragma section(".rdata$T", read)',
            '__declspec(allocate(".CRT$XCA")) PVFV xc_a = 0;',
            '__declspec(allocate(".CRT$XCZ")) PVFV xc_z = 0;',
            "unsigned _tls_index = 0;",
            "#if defined(_M_IX86)",
            '__asm__(".globl __tls_array\\n.set __tls_array, 0x2c");',
            "#endif",
            '#pragma data_seg(".tls")', '__declspec(allocate(".tls")) char _tls_start = 0;',
            '#pragma data_seg(".tls$ZZZ")', '__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;',
            "#pragma data_seg()",
            '__declspec(allocate(".CRT$XLA")) TLSCB xl_a = 0;',
            '__declspec(allocate(".CRT$XLZ")) TLSCB xl_z = 0;',
            "typedef struct { void *start, *end, *index, *callbacks; unsigned zero, flags; } TLSDIR;",
            '__declspec(allocate(".rdata$T")) const TLSDIR _tls_used = '
            "{&_tls_start, &_tls_end, &_tls_index, &xl_a + 1, 0, 0};",
            "int ctor_logs[16] = {" + ", ".join(["1"] * 16) + "}, tls_cb_log = 0;",
            "static void __stdcall hub_tls(void *h, unsigned long reason, void *r) {",
            '  if (!reason) printf("detach tls_cb_log=%d\\n", tls_cb_log); }',
            '__declspec(allocate(".CRT$XLB")) TLSCB hub_tls_p = hub_tls;',
        ]
        names = [f["name"] for _, f in self.funcs()] + sorted(self.weak)
        names += [f"tab_{u['name']}_call" for u in self.units if u["table"] is not None]
        lines += [f"int {name}(void);" for name in names]
        lines.append("int entry(void) {")
        lines.append("  for (PVFV *p = &xc_a + 1; p < &xc_z; p++) if (*p) (*p)();")
        lines.append("  unsigned h = 0; int v;")
        for name in names:
            lines.append(f'  v = {name}(); h = h * 31 + v; printf("{name} %d\\n", v);')
        # One constructor log per unit: a patch runs a new initializer after
        # the others, so only the order within a unit,
        # which C++ fixes, must match a full link.
        for index in range(len(self.units)):
            lines.append(f'  printf("ctor_log u{index}=%d\\n", ctor_logs[{index}]);')
        lines.append('  printf("tls_cb_log=%d\\n", tls_cb_log);')
        lines.append("  ExitProcess(h & 0x7f);")
        lines.append("  return 0;")
        lines.append("}")
        return "\n".join(lines) + "\n"

    def save(self):
        return copy.deepcopy({k: v for k, v in self.__dict__.items() if k != "rng"})

    def restore(self, state):
        self.__dict__.update(copy.deepcopy(state))

    # Edits.
    def edit(self):
        """Apply one random edit; returns its description, or None."""
        kinds = ["const", "call", "global", "inline", "selectany", "string", "tls", "ctor",
                 "import", "weak", "table", "header", "comdat", "func"]
        kind = self.rng.choice(kinds)
        return getattr(self, f"edit_{kind}")()

    def edit_const(self):
        unit, func = self.rng.choice(self.funcs())
        func["const"] = value(self.rng)
        return f"const {func['name']} = {func['const']}"

    def edit_call(self):
        unit, func = self.rng.choice(self.funcs())
        if func["calls"] and self.rng.random() < 0.5:
            removed = func["calls"].pop(self.rng.randrange(len(func["calls"])))
            return f"call {func['name']} drops {removed}"
        callees = [f["name"] for _, f in self.funcs() if f["id"] < func["id"]]
        if not callees:
            return None
        callee = self.rng.choice(callees)
        func["calls"].append(callee)
        return f"call {func['name']} -> {callee}"

    def edit_global(self):
        unit = self.rng.randrange(len(self.units))
        globals_ = self.units[unit]["globals"]
        roll = self.rng.random()
        if globals_ and roll < 0.5:
            name = self.rng.choice(sorted(globals_))
            globals_[name] = value(self.rng)
            return f"global {name} = {globals_[name]}"
        if globals_ and roll < 0.7:
            name = self.rng.choice(sorted(globals_))
            del globals_[name]
            for _, func in self.funcs():
                func["globals"] = [g for g in func["globals"] if g != name]
            return f"global {name} removed"
        name = self.fresh("g")
        globals_[name] = value(self.rng)
        self.rng.choice(self.funcs())[1]["globals"].append(name)
        return f"global {name} added in u{unit}"

    def header_users(self, name):
        for index, func in self.funcs():
            func["header"] = [item for item in func["header"] if item != name]

    def edit_header_kind(self, kind, make):
        items = self.header[kind]
        roll = self.rng.random()
        if items and roll < 0.6:
            name = self.rng.choice(sorted(items))
            items[name] = make()
            return f"{kind} {name} = {items[name]}"
        if items and roll < 0.75:
            name = self.rng.choice(sorted(items))
            del items[name]
            self.header_users(name)
            return f"{kind} {name} removed"
        name = self.fresh({"defines": "HDR", "inlines": "inl", "selectany": "sel"}[kind])
        items[name] = make()
        users = [f for i, f in self.funcs() if self.units[i]["includes"]]
        if users:
            self.rng.choice(users)["header"].append(name)
        return f"{kind} {name} added"

    def edit_inline(self):
        return self.edit_header_kind("inlines", lambda: (value(self.rng), value(self.rng)))

    def edit_selectany(self):
        return self.edit_header_kind("selectany", lambda: value(self.rng))

    def edit_header(self):
        return self.edit_header_kind("defines", lambda: value(self.rng))

    def edit_string(self):
        unit, func = self.rng.choice(self.funcs())
        if func["strings"] and self.rng.random() < 0.7:
            at = self.rng.randrange(len(func["strings"]))
            if self.rng.random() < 0.3:
                return f"string {func['name']} drops {func['strings'].pop(at)!r}"
            func["strings"][at] = " ".join(self.rng.sample(WORDS, self.rng.randrange(1, 4)))
            return f"string {func['name']} = {func['strings'][at]!r}"
        text = " ".join(self.rng.sample(WORDS, 2))
        func["strings"].append(text)
        return f"string {func['name']} adds {text!r}"

    def edit_tls(self):
        unit = self.rng.randrange(len(self.units))
        tls = self.units[unit]["tls"]
        callbacks = self.units[unit]["tls_callbacks"]
        roll = self.rng.random()
        if roll < 0.2:
            if callbacks and self.rng.random() < 0.5:
                callbacks.pop()
                return f"tls callback removed from u{unit}"
            callbacks.append(value(self.rng))
            return f"tls callback added to u{unit}"
        if tls and roll < 0.6:
            name = self.rng.choice(sorted(tls))
            tls[name] = self.rng.choice([0, value(self.rng)])
            return f"tls {name} = {tls[name]}"
        if tls and roll < 0.75:
            name = self.rng.choice(sorted(tls))
            del tls[name]
            for _, func in self.funcs():
                func["tls"] = [t for t in func["tls"] if t != name]
            return f"tls {name} removed"
        users = self.units[unit]["funcs"]
        if not users:
            return None
        name = self.fresh("t")
        tls[name] = self.rng.choice([0, value(self.rng)])
        self.rng.choice(users)["tls"].append(name)
        return f"tls {name} added in u{unit}"

    def edit_ctor(self):
        unit = self.rng.randrange(len(self.units))
        ctors = self.units[unit]["ctors"]
        if ctors and self.rng.random() < 0.3:
            ctors.pop(self.rng.randrange(len(ctors)))
            return f"ctor removed from u{unit}"
        if ctors and self.rng.random() < 0.5:
            at = self.rng.randrange(len(ctors))
            ctors[at] = value(self.rng)
            return f"ctor {at} of u{unit} = {ctors[at]}"
        at = self.rng.randrange(len(ctors) + 1)
        ctors.insert(at, value(self.rng))
        return f"ctor added to u{unit} at {at}"

    def edit_import(self):
        unit, func = self.rng.choice(self.funcs())
        if func["imports"] and self.rng.random() < 0.5:
            return f"import {func['name']} drops {func['imports'].pop()}"
        key = self.rng.choice(sorted(IMPORTS))
        func["imports"].append(key)
        if self.rng.random() < 0.2:
            self.units[unit]["dllimport"] = not self.units[unit]["dllimport"]
        return f"import {func['name']} uses {key}"

    def edit_weak(self):
        if not self.weak or self.rng.random() < 0.15:
            self.add_weak()
            name = max(self.weak, key=lambda n: int(n[1:]))
            self.rng.choice(self.funcs())[1]["weak"].append(name)
            return f"weak {name} added"
        name = self.rng.choice(sorted(self.weak))
        weak = self.weak[name]
        roll = self.rng.random()
        if roll < 0.4:
            others = [u for u in range(len(self.units)) if u != weak["default_unit"]]
            weak["strong_unit"] = None if weak["strong_unit"] is not None else self.rng.choice(others)
            return f"weak {name} strong override in {weak['strong_unit']}"
        if roll < 0.7:
            weak["default"] = value(self.rng)
            return f"weak {name} default = {weak['default']}"
        weak["strong"] = value(self.rng)
        return f"weak {name} strong = {weak['strong']}"

    def edit_table(self):
        unit = self.rng.randrange(len(self.units))
        names = [f["name"] for _, f in self.funcs()]
        table = self.units[unit]["table"]
        if table is None:
            self.units[unit]["table"] = self.rng.sample(names, min(len(names), self.rng.randrange(1, 4)))
            return f"table in u{unit} = {self.units[unit]['table']}"
        roll = self.rng.random()
        if roll < 0.15:
            self.units[unit]["table"] = None
            return f"table in u{unit} removed"
        if roll < 0.5 and table:
            table[self.rng.randrange(len(table))] = self.rng.choice(names)
        elif roll < 0.75:
            table.append(self.rng.choice(names))
        elif table:
            table.pop(self.rng.randrange(len(table)))
        return f"table in u{unit} = {table}"

    def edit_comdat(self):
        if not self.comdats or self.rng.random() < 0.2:
            name = self.fresh("cd")
            self.comdats[name] = {"unit": self.rng.randrange(len(self.units)), "value": value(self.rng)}
            self.rng.choice(self.funcs())[1]["comdats"].append(name)
            return f"comdat {name} added in u{self.comdats[name]['unit']}"
        name = self.rng.choice(sorted(self.comdats))
        roll = self.rng.random()
        if roll < 0.35:
            del self.comdats[name]
            for _, func in self.funcs():
                func["comdats"] = [c for c in func["comdats"] if c != name]
            return f"comdat {name} deleted with its only provider"
        if roll < 0.7:
            self.comdats[name]["unit"] = self.rng.randrange(len(self.units))
            self.comdats[name]["value"] = value(self.rng)
            return f"comdat {name} provided by u{self.comdats[name]['unit']} = {self.comdats[name]['value']}"
        self.comdats[name]["value"] = value(self.rng)
        return f"comdat {name} = {self.comdats[name]['value']}"

    def edit_func(self):
        unit = self.rng.randrange(len(self.units))
        funcs = self.units[unit]["funcs"]
        if len(funcs) > 1 and self.rng.random() < 0.4:
            func = funcs.pop(self.rng.randrange(len(funcs)))
            for _, other in self.funcs():
                other["calls"] = [c for c in other["calls"] if c != func["name"]]
            for u in self.units:
                if u["table"] is not None:
                    u["table"] = [n for n in u["table"] if n != func["name"]]
            return f"func {func['name']} removed"
        name = self.add_func(unit)
        callers = [f for _, f in self.funcs() if f["id"] < self.next_id and f["name"] != name]
        func = self.units[unit]["funcs"][-1]
        if callers:
            func["calls"].append(self.rng.choice(callers)["name"])
        return f"func {name} added in u{unit}"


class Session:
    def __init__(self, args, seed, root):
        self.args, self.seed, self.root = args, seed, root
        self.arch = ARCHES[args.arch]
        self.rng = random.Random(seed)
        self.program = Program(self.rng)
        for sub in ("src", "obj", "live", "scratch", "aux"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        self.compiled = {}  # source name -> digest of what the object was built from
        self.log = []
        self.verdicts = {}

    def run(self, command, env=None, timeout=120):
        result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=timeout)
        self.log.append(f"$ {' '.join(map(str, command))}\n{result.stderr}")
        del self.log[:-12]
        return result

    def setup(self):
        libraries = {}
        for dll, name, stdcall in RUNTIME + [(d, n, s) for d, n, s, _, _ in IMPORTS.values()]:
            if self.args.arch == "i386" and stdcall is not None:
                name = f"{name}@{stdcall}"
            libraries.setdefault(dll, []).append(name)
        for dll, names in libraries.items():
            definition = self.root / "aux" / f"{dll}.def"
            definition.write_text(f"LIBRARY {dll}.dll\nEXPORTS\n" + "\n".join(sorted(names)) + "\n")
            command = ["llvm-dlltool", "-m", self.arch["dlltool"], "-d", definition,
                       "-l", self.root / "aux" / f"{dll}.lib"]
            if self.args.arch == "i386":
                command.append("-k")
            if self.run(command).returncode:
                raise SystemExit(f"llvm-dlltool failed: {self.log[-1]}")

    def compile(self):
        """Write the sources and rebuild what changed; False if clang refused."""
        files = self.program.sources()
        header = files["shared.h"]
        for name, text in files.items():
            path = self.root / "src" / name
            if not path.exists() or path.read_text() != text:
                path.write_text(text)
        wanted = set()
        for name, text in files.items():
            if name == "shared.h":
                continue
            unit = next((u for u in self.program.units if name.startswith(u["name"] + ".")), None)
            opt = unit["opt"] if unit else "-O1"
            includes = unit is not None and unit["includes"]
            digest = hashlib.sha256((text + opt + (header if includes else "")).encode()).hexdigest()
            obj = self.root / "obj" / (name.rsplit(".", 1)[0] + ".obj")
            wanted.add(obj.name)
            if self.compiled.get(name) == digest and obj.exists():
                continue
            compiler = "clang++" if name.endswith(".cpp") else "clang"
            command = [compiler, f"--target={self.arch['triple']}", "-c", "-fno-builtin", opt,
                       "-I", self.root / "src", self.root / "src" / name, "-o", obj]
            if self.args.debug:
                command += ["-g", "-gcodeview"]
            if compiler == "clang++":
                command[3:3] = ["-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"]
            if self.run(command).returncode:
                return False
            self.compiled[name] = digest
        for stale in (self.root / "obj").glob("*.obj"):
            if stale.name not in wanted:
                stale.unlink()
        for stale in (self.root / "src").iterdir():
            if stale.name not in files:
                stale.unlink()
        return True

    def objects(self):
        names = ["main.obj"] + [f"{u['name']}.obj" for u in self.program.units]
        return [self.root / "obj" / name for name in names]

    def link(self, out, cache):
        env = dict(os.environ)
        if cache:
            env.pop("BALD_CACHE", None)
        else:
            env["BALD_CACHE"] = "0"
        # A link tries the re-placing patch first; even seeds try only the
        # in-place one.
        if self.seed % 2 == 0:
            env["BALD_INTERNAL_TEST_PE_REPLACE"] = "0"
        command = [self.args.bald, "--no-fork", "--stats", "/incremental", "/entry:entry",
                   "/subsystem:console", "/nodefaultlib", f"/out:{out / 'prog.exe'}"]
        if self.args.debug:
            command += ["/debug:full", "/pdbaltpath:prog.pdb", f"/pdb:{out / 'prog.pdb'}"]
        command += self.objects()
        command += [self.root / "aux" / "kernel32.lib", self.root / "aux" / "msvcrt.lib"]
        result = self.run(command, env)
        stderr = result.stderr
        if "patch-link" in stderr:
            verdict = "replace" if " pe-replace:" in stderr else "patch"
        elif "null-link" in stderr:
            verdict = "null"
        else:
            verdict = "full"
        return result.returncode == 0, verdict, stderr

    def behaviour(self, image, relocate=False):
        result = emulator.run(str(image), relocate=relocate, max_insns=self.args.max_insns)
        fault = result.fault
        if fault:
            # Addresses differ between layouts; the kind of fault does not.
            fault = " ".join(word for word in fault.split() if not word.startswith("0x"))
        return {"exit": result.exit_code, "stdout": result.stdout, "fault": fault}

    def check(self):
        """Relink after an edit; returns a finding description or None."""
        live_ok, verdict, live_err = self.link(self.root / "live", True)
        scratch_ok, _, scratch_err = self.link(self.root / "scratch", False)
        if not live_ok and not scratch_ok:
            return "invalid"
        if live_ok != scratch_ok:
            return (f"only the {'scratch' if scratch_ok else 'incremental'} link succeeded\n"
                    f"incremental: {live_err[-2000:]}\nscratch: {scratch_err[-2000:]}")
        self.verdicts[verdict] = self.verdicts.get(verdict, 0) + 1
        live, scratch = self.root / "live" / "prog.exe", self.root / "scratch" / "prog.exe"
        if self.args.debug:
            for path in (live, scratch):
                result = self.run(["llvm-pdbutil", "dump", "-summary", "-section-headers", "-symbols", str(path.with_suffix(".pdb"))])
                if result.returncode:
                    return f"PDB after a {verdict} link is unreadable: {result.stderr}"
        expected = self.behaviour(scratch)
        if expected["fault"]:
            return f"the scratch link faults (a generator or emulator gap): {expected['fault']}"
        problems = []
        got = self.behaviour(live)
        if got != expected:
            problems.append(f"behaviour after a {verdict} link differs:\n{diff(expected, got)}")
        moved = self.behaviour(live, relocate=True)
        if moved != expected and got == expected:
            problems.append(f"relocated behaviour after a {verdict} link differs:\n{diff(expected, moved)}")
        try:
            shape = {"live": emulator.structure(str(live)), "scratch": emulator.structure(str(scratch))}
        except (emulator.EmulationError, ValueError, IndexError) as error:
            problems.append(f"an image after a {verdict} link does not parse: {error}")
            return "\n".join(problems)
        # A patch keeps the image's import descriptors,
        # so imports nothing uses any more may stay; none may be missing.
        live_imports, scratch_imports = shape["live"]["imports"], shape["scratch"]["imports"]
        missing = {dll: sorted(set(names) - set(live_imports.get(dll, [])))
                   for dll, names in scratch_imports.items()}
        missing = {dll: names for dll, names in missing.items() if names}
        if missing:
            problems.append(f"imports after a {verdict} link lack {missing}")
        if verdict == "full" and live_imports != scratch_imports:
            problems.append(f"imports after a {verdict} link differ: {live_imports} != {scratch_imports}")
        for key in ("machine", "exports", "tls_callbacks", "subsystem", "entry_in_code"):
            if shape["live"][key] != shape["scratch"][key]:
                problems.append(f"{key} after a {verdict} link differs: {shape['live'][key]} != "
                                f"{shape['scratch'][key]}")
        # Nor does a patch remove sections, such as `.xdata` once no
        # function needs unwind data beyond its packed `.pdata` record.
        names = lambda image: {name for name, _ in shape[image]["sections"]}
        if names("scratch") - names("live"):
            problems.append(f"sections after a {verdict} link lack {sorted(names('scratch') - names('live'))}")
        return "\n".join(problems) or None

    def keep(self, findings, step, edits, finding):
        target = findings / f"{self.args.arch}-seed{self.seed}-step{step}"
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(self.root, target)
        (target / "REPRO.txt").write_text(
            f"arch {self.args.arch}, seed {self.seed}, failed at step {step}\n"
            f"replay: {sys.argv[0]} --arch {self.args.arch} --seed {self.seed} --seeds 1 "
            f"--steps {step}\n\nedits:\n" + "\n".join(edits) + f"\n\nfinding:\n{finding}\n\n"
            "last commands:\n" + "\n".join(self.log))
        return target


def diff(expected, got):
    lines = []
    for key in ("exit", "fault"):
        if expected[key] != got[key]:
            lines.append(f"  {key}: scratch {expected[key]!r}, incremental {got[key]!r}")
    a, b = expected["stdout"].splitlines(), got["stdout"].splitlines()
    for i in range(max(len(a), len(b))):
        left = a[i] if i < len(a) else "<none>"
        right = b[i] if i < len(b) else "<none>"
        if left != right:
            lines.append(f"  line {i + 1}: scratch {left!r}, incremental {right!r}")
    return "\n".join(lines[:20])


def fuzz_seed(args, seed, work, findings, totals):
    root = work / f"{args.arch}-seed{seed}"
    if root.exists():
        shutil.rmtree(root)
    session = Session(args, seed, root)
    session.setup()
    edits = ["0: initial program"]
    if not session.compile():
        print(f"{args.arch} seed {seed}: the generated program does not compile:\n{session.log[-1]}")
        totals["generator"] += 1
        return
    finding = session.check()
    if finding == "invalid":
        print(f"{args.arch} seed {seed}: the generated program does not link:\n{session.log[-1]}")
        totals["generator"] += 1
        return
    step = 0
    while finding is None and step < args.steps:
        step += 1
        state = session.program.save()
        edit = session.program.edit()
        if edit is None:
            continue
        edits.append(f"{step}: {edit}")
        if not session.compile():
            # A generator gap, not a linker finding: report it, undo it.
            totals["generator"] += 1
            print(f"{args.arch} seed {seed} step {step}: {edit!r} does not compile:\n{session.log[-1][-1500:]}")
            edits[-1] += " (does not compile: undone)"
            session.program.restore(state)
            session.compile()
            continue
        totals["steps"] += 1
        finding = session.check()
        if finding == "invalid":
            totals["invalid"] += 1
            edits[-1] += " (both links refused: undone)"
            session.program.restore(state)
            session.compile()
            finding = session.check()
            if finding == "invalid":
                finding = "undoing an edit both links refused leaves a program neither links"
    for verdict, count in session.verdicts.items():
        totals["verdicts"][verdict] = totals["verdicts"].get(verdict, 0) + count
    if finding is not None:
        target = session.keep(findings, step, edits, finding)
        totals["findings"] += 1
        print(f"FINDING {args.arch} seed {seed} step {step}: {finding.splitlines()[0]}\n  kept in {target}")
    elif not args.keep:
        shutil.rmtree(root, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--bald", default=str(ROOT / "target" / "ci-test" / "bald"),
                        help="a bald built with the test-hooks feature")
    parser.add_argument("--arch", choices=sorted(ARCHES), default="x64")
    parser.add_argument("--seed", type=int, default=1, help="first seed")
    parser.add_argument("--seeds", type=int, default=1000)
    parser.add_argument("--steps", type=int, default=25, help="edits per seed")
    parser.add_argument("--seconds", type=float, default=None, help="start no seed after this long")
    parser.add_argument("--work", type=Path, default=None, help="working directory (default: a new temporary one)")
    parser.add_argument("--keep", action="store_true", help="keep every seed's directory")
    parser.add_argument("--debug", action="store_true", help="compile CodeView, update PDBs and validate them with llvm-pdbutil")
    parser.add_argument("--max-insns", type=int, default=20_000_000)
    args = parser.parse_args()
    for tool in ("clang", "clang++", "llvm-dlltool"):
        if shutil.which(tool) is None:
            print(f"skipping: {tool} unavailable")
            return 0
    if not os.path.exists(args.bald):
        print(f"skipping: no Bald binary at {args.bald}")
        return 0
    work = args.work or Path(tempfile.mkdtemp(prefix="bald-pe-relink-behavior-"))
    work.mkdir(parents=True, exist_ok=True)
    findings = work / "findings"
    findings.mkdir(exist_ok=True)
    totals = {"steps": 0, "invalid": 0, "findings": 0, "generator": 0, "verdicts": {}}
    start = time.monotonic()
    seeds = 0
    for seed in range(args.seed, args.seed + args.seeds):
        if args.seconds is not None and time.monotonic() - start > args.seconds:
            break
        fuzz_seed(args, seed, work, findings, totals)
        seeds += 1
    verdicts = ", ".join(f"{k} {v}" for k, v in sorted(totals["verdicts"].items()))
    print(f"{args.arch}: {seeds} seeds, {totals['steps']} edits ({verdicts}), {totals['invalid']} undone, "
          f"{totals['generator']} generator failures, {totals['findings']} findings")
    if totals["findings"] or totals["generator"]:
        print(f"findings in {findings}")
    elif args.work is None and not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if totals["findings"] or totals["generator"] else 0


if __name__ == "__main__":
    sys.exit(main())
