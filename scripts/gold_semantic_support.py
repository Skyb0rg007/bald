"""Independent ELF invariants and isolated replays of gold fixture links."""
import json
import os
from pathlib import Path
import subprocess

from elf_facts import Elf
from upstream_testsuite import identity, linker_shim, run


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def section(elf, name):
    return next(s for s in elf.sections if s["name"] == name)


def symbols(elf):
    return {s["name"]: s for table in elf.sections if table["type"] == 2 for s in elf.symbols(table)}


def mapped(elf, address, size=1, flags=4):
    return any(p["type"] == 1 and p["vaddr"] <= address
               and address + size <= p["vaddr"] + p["memsz"]
               and p["flags"] & flags == flags for p in elf.segments)


def loader(elf):
    """Check byte/address correspondence, permissions, interpreter and AT_PHDR."""
    loads = [p for p in elf.segments if p["type"] == 1]
    require(loads, "no LOAD segments")
    for p in loads:
        require(p["filesz"] <= p["memsz"], "LOAD file size exceeds memory size")
        require(p["offset"] + p["filesz"] <= len(elf.data), "LOAD exceeds file")
        a = p["align"]
        require(a in (0, 1) or a & (a - 1) == 0, "LOAD alignment is not a power of two")
        require(a <= 1 or (p["vaddr"] - p["offset"]) % a == 0, "incongruent LOAD")
    for s in elf.sections:
        if not s["flags"] & 2 or not s["size"] or s["flags"] & 0x400:
            continue
        flags = 4 | (2 if s["flags"] & 1 else 0) | (1 if s["flags"] & 4 else 0)
        require(mapped(elf, s["addr"], s["size"], flags), "unmapped section/permissions: " + s["name"])
        require(s["align"] <= 1 or s["addr"] % s["align"] == 0, "section alignment: " + s["name"])
        if s["type"] != 8:
            require(any(p["vaddr"] <= s["addr"] and s["addr"] + s["size"] <= p["vaddr"] + p["filesz"]
                        and p["offset"] + s["addr"] - p["vaddr"] == s["offset"] for p in loads),
                    "section bytes map at the wrong address: " + s["name"])
    if elf.entry:
        require(mapped(elf, elf.entry, flags=1), "entry is not executable")
    for p in elf.segments:
        if p["type"] == 6:
            size = elf.phnum * elf.phentsize
            require(p["offset"] == elf.phoff and p["filesz"] >= size, "wrong PHDR table range")
            require(any(q["offset"] <= elf.phoff and elf.phoff + size <= q["offset"] + q["filesz"]
                        and q["vaddr"] + elf.phoff - q["offset"] == p["vaddr"] for q in loads),
                    "PHDR table is not mapped at AT_PHDR")
        if p["type"] == 2:
            require(mapped(elf, p["vaddr"], p["filesz"]), "DYNAMIC is not mapped")
    interps = [p for p in elf.segments if p["type"] == 3]
    require(len(interps) <= 1, "multiple interpreters")
    if interps:
        p = interps[0]
        require(1 < p["filesz"] <= 4096, "interpreter segment exceeds Linux pathname limit")
        body = elf.data[p["offset"]:p["offset"] + p["filesz"]]
        require(len(body) == p["filesz"] and body[-1] == 0 and b"\0" in body,
                "unterminated interpreter")
        require(os.path.isfile(os.fsdecode(body.split(b"\0")[0])), "interpreter does not exist")
    return {"loads": len(loads), "interpreter_size": interps[0]["filesz"] if interps else None}


class Case:
    def __init__(self, work, source, side, linker, name):
        self.work, self.source, self.side = work, source, side
        self.suite = work / (side + "-testsuite")
        self.output = work / "semantic" / side / name.replace(":", "/")
        self.output.mkdir(parents=True, exist_ok=True)
        self.log = self.output / "commands.log"
        self.observations, self.adaptations, self.inputs = [], [], {}
        trace = self.output / "links.jsonl"
        self.linker = linker_shim(self.output / "linker", linker, trace, "ld.bfd" if side == "bald" else "ld")
        self.llvm_linker = linker_shim(self.output / "llvm-linker", linker, trace, "ld.lld") if side == "bald" else self.linker
        self.links = [json.loads(line)["args"] for line in (work / (side + "-links.jsonl")).read_text().splitlines()]
        self.counter = 0

    def command(self, args, *, cwd=None, expected=0):
        self.counter += 1
        log = self.output / f"command-{self.counter}.log"
        status = run(args, cwd or self.suite, log, env=dict(os.environ, BALD_CACHE="0"), timeout=30)
        text = log.read_text(errors="replace")
        with self.log.open("a") as stream:
            stream.write(json.dumps({"args": list(map(str, args)), "exit": status}) + "\n" + text + "\n")
        require(status != 124, "command timed out")
        require(status == expected if expected is not None else status != 0,
                f"command exited {status}, expected {expected}: {text[-1800:]}")
        return text

    def ld(self, args, *, expected=0, elf_mode="gnu"):
        args = (["--no-fork", "--threads=1"] if self.side == "bald" else []) + list(args)
        linker = self.llvm_linker if elf_mode == "lld" else self.linker
        return self.command([linker, *args], expected=expected)

    def recipe(self, target):
        def output(args):
            return next((args[i + 1] for i in reversed(range(len(args)-1)) if args[i] == "-o"), None)
        args = next(a.copy() for a in reversed(self.links) if output(a) == target)
        for arg in args:
            path = self.suite / arg
            if path.suffix in (".o", ".so", ".t", ".lds") and path.is_file():
                self.inputs[arg] = identity(path)
        return args

    def replay(self, target, *, replace=None, extra=(), expected=0, filename=None, elf_mode="gnu"):
        args = self.recipe(target)
        out = self.output / (filename or Path(target).name)
        args = [str((replace or {}).get(a, a)) for a in args]
        for i, arg in enumerate(args):
            if arg == "-o": args[i+1] = str(out)
            if arg in ("-Map", "--Map"): args[i+1] = str(self.output / "image.map")
            if arg.startswith(("-Map=", "--Map=")): args[i] = "-Map=" + str(self.output / "image.map")
        text = self.ld([*args, *extra], expected=expected, elf_mode=elf_mode)
        if expected is None:
            require(not out.exists(), "failed link left a runnable output")
            return text
        require(out.is_file(), "link reported success without an output")
        return out

    def compile(self, source, *, name="probe.c", flags=()):
        path = self.output / name
        path.write_text(source)
        obj = path.with_suffix(".o")
        self.command(["g++" if path.suffix == ".cc" else "gcc", "-c", *flags, path, "-o", obj])
        return obj

    def elf(self, path):
        return Elf(Path(path).read_bytes())

    def execute(self, path, expected=0):
        self.command([str(Path(path).resolve())], expected=expected)
        self.observations.append({"execution": Path(path).name, "exit": expected})

    def inspect(self, path):
        result = loader(self.elf(path))
        self.observations.append({"image": Path(path).name, **result})

    def adapted_script(self, target):
        args = self.recipe(target)
        index = next(i+1 for i, a in enumerate(args) if a == "-T")
        original = args[index]
        path = self.suite / original
        contents = path.read_text()
        require("{" in contents, "no script body")
        script = self.output / "mapped-headers.lds"
        script.write_text(contents.replace("{", "{ . = 0x400000 + SIZEOF_HEADERS;", 1))
        self.adaptations.append("Copy script and set its initial dot to 0x400000 + SIZEOF_HEADERS; original is unchanged")
        return {original: script}

    def driver(self, target, source, *, flags=()):
        args = self.recipe(target)
        originals = [a for a in args if a.endswith(".o") and "/" not in a]
        original = next(a for a in originals if "main" in symbols(self.elf(self.suite/a)))
        renamed = self.output / "original.o"
        self.command(["objcopy", "--redefine-sym", "main=gold_original_main", self.suite/original, renamed])
        driver = self.compile(source, flags=flags)
        self.adaptations.append("Rename original main in an object copy; companion main checks values/alignment instead of allocation order")
        return self.replay(target, replace={original: renamed}, extra=[str(driver)])
