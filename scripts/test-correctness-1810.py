#!/usr/bin/env python3
"""F1810-F1816 PE interoperability and mixed ARM-profile runtime regressions.

Build bald first; set BALD to override target/debug/bald. Requires llvm-mc,
llvm-readobj, llvm-nm, GNU x86_64/i686-w64-mingw32-ld and qemu-arm on PATH.
Quoted DEF parsing and archive exclusion cases also have crate-level tests.
"""

import os, pathlib, subprocess, tempfile, unittest

BIN = pathlib.Path(
    os.environ.get(
        "BALD", str(pathlib.Path(__file__).resolve().parents[1] / "target/debug/bald")
    )
).resolve()


class Backlog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = pathlib.Path(self.tmp.name)
        for name in ["x86_64-w64-mingw32-ld", "ld.lld"]:
            (self.d / name).symlink_to(BIN)

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, *args):
        p = subprocess.run(
            [str(a) for a in args],
            cwd=self.d,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def obj(self, name, asm, triple="x86_64-w64-windows-gnu"):
        (self.d / (name + ".s")).write_text(asm)
        self.run_tool(
            "llvm-mc",
            "-triple=" + triple,
            "-filetype=obj",
            name + ".s",
            "-o",
            name + ".o",
        )

    def link(self, *args, lld=False):
        self.run_tool(self.d / ("ld.lld" if lld else "x86_64-w64-mingw32-ld"), *args)

    def exports(self, name):
        return self.run_tool("llvm-readobj", "--coff-exports", name)

    def test_x64_decorated_client(self):
        self.obj(
            "p",
            '.text\n.globl "sf@8"\n.def "sf@8"; .scl 2; .type 32; .endef\n"sf@8": ret\n',
        )
        (self.d / "p.def").write_text("EXPORTS sf\n")
        self.link(
            "--shared", "p.o", "p.def", "-e0", "-o", "p.dll", "--out-implib", "p.a"
        )
        out = self.run_tool("llvm-nm", "p.a")
        self.assertIn("__imp_sf@8", out)
        self.obj("u", '.text\n.globl main\nmain: call "sf@8"\nret\n')
        self.run_tool(
            "x86_64-w64-mingw32-ld", "u.o", "p.a", "-e", "main", "-o", "u.exe"
        )

    def test_dll_precedence(self):
        for name in ["a", "b", "c"]:
            self.obj(name, ".text\n.globl which\nwhich: ret\n")
            (self.d / (name + ".def")).write_text("EXPORTS which\n")
            self.link(
                "--shared", name + ".o", name + ".def", "-e0", "-o", name + ".dll"
            )
        self.obj("u", ".text\n.globl main\nmain: call which\nret\n")
        for dlls, winner in [
            (["a.dll", "b.dll"], "b.dll"),
            (["a.dll", "b.dll", "c.dll"], "c.dll"),
            (["a.dll", "b.dll", "a.dll"], "b.dll"),
        ]:
            self.link("u.o", *dlls, "-e", "main", "-o", "out.exe")
            out = self.run_tool("llvm-readobj", "--coff-imports", "out.exe")
            self.assertIn("Name: " + winner, out)

    def test_auto_directive_and_import_library(self):
        self.obj(
            "p",
            '.text\n.globl fq\n.def fq; .scl 2; .type 32; .endef\nfq: ret\n.data\n.globl dq\ndq: .long 1\n.section .drectve,"yn"\n.ascii " -export:fq,private -export:dq,data,private"\n',
        )
        self.link(
            "-m",
            "i386pep",
            "--shared",
            "p.o",
            "--export-all-symbols",
            "-e",
            "fq",
            "-o",
            "p.dll",
            "--out-implib",
            "p.a",
            lld=True,
        )
        out = self.run_tool("llvm-nm", "p.a")
        self.assertIn("__imp_fq", out)
        self.assertIn("__imp_dq", out)

    def test_gnu_downstream_auto_exports(self):
        self.obj("p", ".text\n.globl fq\n.def fq; .scl 2; .type 32; .endef\nfq: ret\n")
        self.link(
            "--shared",
            "p.o",
            "--export-all-symbols",
            "-e0",
            "-o",
            "p.dll",
            "--out-implib",
            "p.a",
        )
        self.obj(
            "u",
            ".text\n.globl usea\n.def usea; .scl 2; .type 32; .endef\nusea: call fq\nret\n",
        )
        self.link("--shared", "u.o", "p.a", "-e0", "-o", "u.dll")
        out = self.exports("u.dll")
        self.assertIn("Name: usea", out)
        self.assertNotIn("IMPORT_DESCRIPTOR", out)
        self.assertNotIn("_iname", out)
        self.run_tool(
            "x86_64-w64-mingw32-ld", "--shared", "u.o", "p.a", "-e0", "-o", "gnu.dll"
        )
        out = self.exports("gnu.dll")
        self.assertNotIn("IMPORT_DESCRIPTOR", out)
        self.assertNotIn("_iname", out)

    def test_gnu_i386_downstream_auto_exports(self):
        self.obj(
            "p",
            ".text\n.globl _fq\n.def _fq; .scl 2; .type 32; .endef\n_fq: ret\n",
            "i686-w64-windows-gnu",
        )
        self.link(
            "-m",
            "i386pe",
            "--shared",
            "p.o",
            "--export-all-symbols",
            "-e0",
            "-o",
            "p.dll",
            "--out-implib",
            "p.a",
        )
        self.obj(
            "u",
            ".text\n.globl _usea\n.def _usea; .scl 2; .type 32; .endef\n_usea: call _fq\nret\n",
            "i686-w64-windows-gnu",
        )
        self.run_tool(
            "i686-w64-mingw32-ld",
            "-m",
            "i386pe",
            "--shared",
            "u.o",
            "p.a",
            "-e0",
            "-o",
            "u.dll",
        )
        out = self.exports("u.dll")
        self.assertIn("Name: usea", out)
        self.assertNotIn("IMPORT_DESCRIPTOR", out)
        self.assertNotIn("_iname", out)

    def test_mixed_arm_long_range_calls(self):
        self.obj(
            "a",
            '.arch armv5te\n.globl _start\n.type _start,%function\n_start:\nmov r0,#0\nbl farA\nbl farT\ncmp r0,#28\nblne farA\nbleq farT\nb farExit\n.section .far,"ax"\n.type farA,%function\nfarA: add r0,r0,#7\nbx lr\n.thumb\n.syntax unified\n.thumb_func\nfarT: adds r0,#21\nbx lr\n.thumb_func\nfarExit: movs r7,#1\nsvc 0\n',
            "armv7a-linux-gnueabi",
        )
        self.obj(
            "m", ".arch armv7-m\n.thumb\n.syntax unified\nnop\n", "thumbv7m-none-eabi"
        )
        (self.d / "layout.ld").write_text(
            "SECTIONS { . = 0x10000; .text : { *(.text) } .far 0x3000000 : { *(.far) } }"
        )
        self.link("a.o", "m.o", "-T", "layout.ld", "-o", "arm", lld=True)
        result = subprocess.run(
            ["qemu-arm", "-cpu", "arm926", str(self.d / "arm")], timeout=5
        )
        self.assertEqual(result.returncode, 49)

    def test_mixed_arm_profile(self):
        for arch, cpu in [
            ("armv4t", "ti925t"),
            ("armv5te", "arm926"),
            ("armv6", "arm1176"),
        ]:
            self.obj(
                "a",
                f".arch {arch}\n.globl _start\n.type _start,%function\n_start:\nmov r0,#5\nb f\n",
                "armv7a-linux-gnueabi",
            )
            self.obj(
                "b",
                ".arch armv7-m\n.thumb\n.syntax unified\n.globl f\n.type f,%function\n.thumb_func\nf:\nadds r0,#37\nmovs r7,#1\nsvc 0\n",
                "thumbv7m-none-eabi",
            )
            self.link("a.o", "b.o", "-o", "arm", lld=True)
            p = subprocess.run(
                ["qemu-arm", "-cpu", cpu, str(self.d / "arm")], timeout=5
            )
            self.assertEqual(p.returncode, 42, arch)


if __name__ == "__main__":
    unittest.main()
