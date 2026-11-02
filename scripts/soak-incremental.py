#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential soak for the incremental patch ladder (rounds 57-58).

Random edit cycles over several target types. After every relink through
the cache, the SAME inputs are linked from scratch (BALD_CACHE=0) and the
outputs byte-compared for byte-preserving routes. Driver links can re-place
functions into owned reserves, so their execution is compared instead. Any
mismatch preserves the inputs as a repro. Verdicts are tallied so we can see
the fast paths actually firing.
"""
import os, random, subprocess, sys, shutil, tempfile

BALD = os.environ.get(
    "BALD",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target/release/bald"),
)
ROOT = tempfile.mkdtemp(prefix="bald-soak-")
random.seed(int(sys.argv[1]) if len(sys.argv) > 1 else 58)

OPS = ["a += x * {k};", "a ^= {k};", "a -= x + {k};", "a |= {k};",
       "a &= 0xffff ^ {k};", "a += {k};", "a ^= x << ({k} % 5);"]

def body(nops):
    lines = [OPS[random.randrange(len(OPS))].format(k=random.randrange(1, 9999))
             for _ in range(nops)]
    return " ".join(lines)

def func(name, call=None, nops=6):
    inner = body(nops)
    callpart = f" a += {call}(a);" if call else ""
    return f"int {name}(int x) {{ int a = x + 3; {inner}{callpart} return a; }}\n"

def run(cmd, cwd, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)

def verdict(stderr):
    if "bald: replace-link" in stderr:
        return "replace"
    if "bald: null-link" in stderr:
        return "null"
    if "bald: patch-link" in stderr:
        return "patch"
    return "full"

class Target:
    """One linked artifact plus its regeneration rules."""
    oracle = "byte-identical"
    def __init__(self, name, cycles):
        self.name, self.cycles = name, cycles
        self.dir = os.path.join(ROOT, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        self.tally = {"null": 0, "patch": 0, "replace": 0, "full": 0}

    def cc(self, fname, src, flags):
        with open(os.path.join(self.dir, fname), "w") as f:
            f.write(src)
        r = run(["cc", "-c"] + flags + [fname], self.dir)
        assert r.returncode == 0, r.stderr

    def edit_and_link(self):
        picks = random.sample(range(3), 2 if random.random() < 0.34 else 1)
        for i in picks:
            self.nops[i] = max(2, self.nops[i] + random.randrange(-2, 3))
            self.regen(i)
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr
        self.tally[verdict(r.stderr)] += 1

    def check_identity(self, out, scratch_cmd):
        r = run(scratch_cmd, self.dir, env={"BALD_CACHE": "0"})
        assert r.returncode == 0, r.stderr
        a = open(os.path.join(self.dir, out), "rb").read()
        b = open(os.path.join(self.dir, "scratch.bin"), "rb").read()
        if a != b:
            print(f"MISMATCH in {self.name} — repro preserved in {self.dir}")
            sys.exit(1)

    def check_execution(self, out, scratch_cmd):
        r = run(scratch_cmd, self.dir, env={"BALD_CACHE": "0"})
        assert r.returncode == 0, r.stderr
        actual = run(["./" + out], self.dir)
        expected = run(["./scratch.bin"], self.dir)
        def result(p):
            return p.returncode, p.stdout, p.stderr
        if result(actual) != result(expected):
            print(f"MISMATCH in {self.name} — repro preserved in {self.dir}")
            print(f"cached: {result(actual)!r}; scratch: {result(expected)!r}")
            sys.exit(1)

class StaticExe(Target):
    """bald-direct, no libc, default unwind tables ON (eh body-copy path)."""
    FLAGS = ["-O1", "-ffunction-sections", "-fno-pic"]
    MAIN = ('int f0(int); int f1(int); int f2(int);\n'
            'void _start(void) { int r = f0(1) ^ f1(2) ^ f2(3);\n'
            '__asm__ volatile("mov $60, %%eax; mov %0, %%edi; syscall"'
            ' :: "r"(r) : "eax", "edi"); }\n')

    def prep(self):
        # f0 leaf, f1 calls extern helper (non-leaf CFI), f2 leaf.
        self.nops = [6, 6, 6]
        self.cc("h.c", "int helper(int x) { return x + 1; }\n", self.FLAGS)
        for i in range(3):
            self.regen(i)
        self.cc("main.c", self.MAIN, self.FLAGS)
        self.link_args = [BALD, "--no-fork", "--incremental", "--stats",
                          "-o", "out", "h.o", "f0.o", "f1.o", "f2.o", "main.o"]
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr

    def regen(self, i):
        call = "helper" if i == 1 else None
        self.cc(f"f{i}.c",
                ("int helper(int);\n" if call else "") + func(f"f{i}", call, self.nops[i]),
                self.FLAGS)

    def cycle(self):
        # A third of cycles edit TWO files at once — the multi-file patch
        # regime (each drifted file must independently pass its shape check,
        # and the combined plan must still land byte-identical).
        self.edit_and_link()
        assert run(["./out"], self.dir).returncode is not None  # must execute
        self.check_identity("out", [BALD, "--no-fork", "--incremental", "-o",
                                    "scratch.bin", "h.o", "f0.o", "f1.o", "f2.o", "main.o"])


class Aarch64StaticExe(StaticExe):
    """Cross-linked AArch64 executable: leaf edits exercise resize, symtab,
    and eh_frame repair; the non-leaf function deliberately supplies full
    fallbacks when an instruction relocation moves. Execution needs qemu,
    but byte identity against a scratch link does not."""
    MAIN = ('.globl _start\n_start:\n bl f0\n mov w19, w0\n bl f1\n eor w19, w19, w0\n'
            ' bl f2\n eor w0, w19, w0\n mov w8, #93\n svc #0\n')

    def cc(self, fname, src, flags):
        with open(os.path.join(self.dir, fname), "w") as f:
            f.write(src)
        r = run(["clang", "-target", "aarch64-linux-gnu", "-c"] + flags +
                [fname, "-o", os.path.splitext(fname)[0] + ".o"], self.dir)
        assert r.returncode == 0, r.stderr

    def prep(self):
        self.nops = [6, 6, 6]
        self.cc("h.c", "int helper(int x) { return x + 1; }\n", self.FLAGS)
        for i in range(3):
            self.regen(i)
        self.cc("main.s", self.MAIN, [])
        self.link_args = [BALD, "--no-fork", "--incremental", "--stats",
                          "-o", "out", "h.o", "f0.o", "f1.o", "f2.o", "main.o"]
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr

    def cycle(self):
        self.edit_and_link()
        self.check_identity("out", [BALD, "--no-fork", "--incremental", "-o",
                                    "scratch.bin", "h.o", "f0.o", "f1.o", "f2.o", "main.o"])

class SharedLib(Target):
    """bald-direct -shared: exported symbols, dynsym st_size repair path."""
    FLAGS = ["-O1", "-ffunction-sections", "-fPIC"]

    def prep(self):
        self.nops = [6, 6]
        self.cc("h.c", "int helper(int x) { return x * 2 + 1; }\n", self.FLAGS)
        for i in range(2):
            self.regen(i)
        self.link_args = [BALD, "--no-fork", "--incremental", "--stats",
                          "-shared", "-o", "out", "h.o", "g0.o", "g1.o"]
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr

    def regen(self, i):
        call = "helper" if i == 0 else None
        self.cc(f"g{i}.c",
                ("int helper(int);\n" if call else "") + func(f"g{i}", call, self.nops[i]),
                self.FLAGS)

    def cycle(self):
        i = random.randrange(2)
        self.nops[i] = max(2, self.nops[i] + random.randrange(-2, 3))
        self.regen(i)
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr
        self.tally[verdict(r.stderr)] += 1
        self.check_identity("out", [BALD, "--no-fork", "--incremental", "-shared",
                                    "-o", "scratch.bin", "h.o", "g0.o", "g1.o"])

class DriverPie(Target):
    """gcc-driver dynamic PIE: crt files, libc, un-exported globals."""
    oracle = "execution-equivalent"
    FLAGS = ["-O1", "-ffunction-sections"]

    def prep(self):
        os.makedirs(os.path.join(self.dir, "ld"))
        os.symlink(BALD, os.path.join(self.dir, "ld", "ld"))
        self.nops = [6]
        self.regen(0)
        self.cc("main.c", '#include <stdio.h>\nint f0(int);\n'
                'int main() { printf("%d\\n", f0(7)); return 0; }\n', self.FLAGS)
        self.link = ["gcc", "-B./ld", "-Wl,--incremental,--stats",
                     "f0.o", "main.o", "-o", "out"]
        r = run(self.link, self.dir)
        assert r.returncode == 0, r.stderr

    def regen(self, i):
        self.cc("f0.c", func("f0", None, self.nops[0]), self.FLAGS)

    def cycle(self):
        self.nops[0] = max(2, self.nops[0] + random.randrange(-2, 3))
        self.regen(0)
        r = run(self.link, self.dir)
        assert r.returncode == 0, r.stderr
        self.tally[verdict(r.stderr)] += 1
        assert run(["./out"], self.dir).returncode == 0
        scr = ["gcc", "-B./ld", "-Wl,--incremental", "f0.o", "main.o",
               "-o", "scratch.bin"]
        self.check_execution("out", scr)

class CppThrow(Target):
    """g++ static with exceptions: throw through edited middle frames."""
    oracle = "execution-equivalent"
    FLAGS = ["-O1", "-ffunction-sections"]

    def prep(self):
        os.makedirs(os.path.join(self.dir, "ld"))
        os.symlink(BALD, os.path.join(self.dir, "ld", "ld"))
        self.nops = [5]
        self.regen(0)
        self.cxx("main.cpp", '#include <cstdio>\nint pad(int);\n'
                 'int main() { try { pad(4); } catch (int e)'
                 ' { std::printf("caught %d\\n", e); return 42; } return 1; }\n')
        self.link = ["g++", "-B./ld", "-static", "-Wl,--incremental,--stats",
                     "t.o", "main.o", "-o", "out"]
        r = run(self.link, self.dir)
        assert r.returncode == 0, r.stderr

    def cxx(self, fname, src):
        with open(os.path.join(self.dir, fname), "w") as f:
            f.write(src)
        r = run(["g++", "-c"] + self.FLAGS + [fname], self.dir)
        assert r.returncode == 0, r.stderr

    def regen(self, i):
        inner = body(self.nops[0])
        self.cxx("t.cpp",
                 "int flag;\n"
                 "int depth(int x) { if (x != flag) throw x; return x; }\n"
                 f"int pad(int x) {{ int a = x * 3 + 1; {inner} return depth(a) + 2; }}\n")

    def cycle(self):
        self.nops[0] = max(2, self.nops[0] + random.randrange(-2, 3))
        self.regen(0)
        r = run(self.link, self.dir)
        assert r.returncode == 0, r.stderr
        self.tally[verdict(r.stderr)] += 1
        rr = run(["./out"], self.dir)
        assert rr.returncode == 42, f"exception not caught: {rr.returncode}"
        scr = ["g++", "-B./ld", "-static", "-Wl,--incremental", "t.o", "main.o",
               "-o", "scratch.bin"]
        self.check_execution("out", scr)


class GcStaticExe(StaticExe):
    """StaticExe under --gc-sections: every file carries an UNUSED function
    for gc to drop, and the patch machinery must keep its verdicts sound
    when jobs are a subset of sections."""
    def prep(self):
        self.nops = [6, 6, 6]
        self.cc("h.c", "int helper(int x) { return x + 1; }\n", self.FLAGS)
        for i in range(3):
            self.regen(i)
        self.cc("main.c", self.MAIN, self.FLAGS)
        self.link_args = [BALD, "--no-fork", "--incremental", "--gc-sections",
                          "--stats", "-o", "out", "h.o", "f0.o", "f1.o", "f2.o", "main.o"]
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr

    def regen(self, i):
        call = "helper" if i == 1 else None
        body = ("int helper(int);\n" if call else "") + func(f"f{i}", call, self.nops[i])
        body += func(f"unused{i}", None, 4)  # gc fodder
        self.cc(f"f{i}.c", body, self.FLAGS)


    def check_identity(self, out, scratch_cmd):
        scratch_cmd = scratch_cmd[:3] + ["--gc-sections"] + scratch_cmd[3:]
        super().check_identity(out, scratch_cmd)


class ArchiveExe(Target):
    """One edited object lives inside an archive: member edits re-pack the
    .a, whose note-level invalidation must force sound full links (members
    carry no patch state)."""
    FLAGS = ["-O1", "-ffunction-sections", "-fno-pic"]
    MAIN = ('int f0(int); int g0(int);\n'
            'void _start(void) { int r = f0(1) ^ g0(2);\n'
            '__asm__ volatile("mov $60, %%eax; mov %0, %%edi; syscall"'
            ' :: "r"(r) : "eax", "edi"); }\n')

    def prep(self):
        self.nops = [6, 6]
        self.cc("f0.c", func("f0", None, self.nops[0]), self.FLAGS)
        self.regen_member()
        self.cc("main.c", self.MAIN, self.FLAGS)
        self.link_args = [BALD, "--no-fork", "--incremental", "--stats",
                          "-o", "out", "f0.o", "libt.a", "main.o"]
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr

    def regen_member(self):
        self.cc("g0.c", func("g0", None, self.nops[1]), self.FLAGS)
        assert run(["ar", "rcs", "libt.a", "g0.o"], self.dir).returncode == 0

    def cycle(self):
        if random.random() < 0.5:
            self.nops[0] = max(2, self.nops[0] + random.randrange(-2, 3))
            self.cc("f0.c", func("f0", None, self.nops[0]), self.FLAGS)
        else:
            self.nops[1] = max(2, self.nops[1] + random.randrange(-2, 3))
            self.regen_member()
        r = run(self.link_args, self.dir)
        assert r.returncode == 0, r.stderr
        self.tally[verdict(r.stderr)] += 1
        assert run(["./out"], self.dir).returncode is not None
        self.check_identity("out", [BALD, "--no-fork", "--incremental", "-o",
                                    "scratch.bin", "f0.o", "libt.a", "main.o"])

def elf_x86_64_host():
    """The ladder is x86-64 Linux ELF by construction — `_start` exits through
    a raw `syscall` with %eax/%edi, and the targets link against a Linux libc.

    Probed rather than assumed, and probed for the MACHINE and not just the
    format: on arm64 macOS the first target died inside prep() on `unknown
    register name 'eax'`, an assertion failure that aborted test-all.sh --full
    before the self-host and corpus stages. A crash is not a verdict; a host
    that cannot run the soak should say so and let the rest of the sweep run.
    """
    d = tempfile.mkdtemp(prefix="bald-soak-probe-")
    with open(os.path.join(d, "p.c"), "w") as f:
        f.write("int probe(void){ return 0; }\n")
    r = subprocess.run(["cc", "-c", "p.c", "-o", "p.o"], cwd=d, capture_output=True)
    if r.returncode != 0:
        print("skipping: no working cc")
        print("skipping: this is a loud skip, not a pass: the patch ladder was NOT soaked")
        return False
    hdr = open(os.path.join(d, "p.o"), "rb").read(20)
    # e_machine is a halfword at 18; EM_X86_64 is 62.
    if hdr[:4] != b"\x7fELF" or int.from_bytes(hdr[18:20], "little") != 62:
        print(f"skipping: cc does not emit x86-64 ELF on this host ({sys.platform})")
        print("skipping: this is a loud skip, not a pass: the patch ladder was NOT soaked")
        return False
    return True


def aarch64_clang():
    """Clang's integrated cross assembler is enough: the soak never runs the
    artifact, and bald plus the scratch bald invocation are the two paths
    being compared."""
    d = tempfile.mkdtemp(prefix="bald-soak-aarch64-probe-")
    with open(os.path.join(d, "p.c"), "w") as f:
        f.write("int probe(void){ return 0; }\n")
    r = subprocess.run(["clang", "-target", "aarch64-linux-gnu", "-c",
                        "p.c", "-o", "p.o"], cwd=d, capture_output=True)
    if r.returncode != 0:
        print("skipping aarch64 incremental soak: clang cross-target unavailable")
        return False
    hdr = open(os.path.join(d, "p.o"), "rb").read(20)
    if hdr[:4] != b"\x7fELF" or int.from_bytes(hdr[18:20], "little") != 183:
        print("skipping aarch64 incremental soak: clang did not emit AArch64 ELF")
        return False
    return True


if not elf_x86_64_host():
    sys.exit(0)

targets = [StaticExe("staticexe", 150), SharedLib("sharedlib", 100),
           GcStaticExe("gcstatic", 80), ArchiveExe("archive", 60),
           DriverPie("driverpie", 60), CppThrow("cppthrow", 25)]
if aarch64_clang():
    targets.append(Aarch64StaticExe("aarch64-static", 120))
for t in targets:
    t.prep()
    for c in range(t.cycles):
        t.cycle()
    print(f"{t.name}: {t.cycles} cycles, verdicts {t.tally} — all {t.oracle}")
print("SOAK CLEAN")
