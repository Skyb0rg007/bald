#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Regression coverage for byte-preserving and re-placing ELF test oracles."""

import contextlib
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from elf_facts import Elf
from incremental_elf_oracle import Mismatch, compare_execution, compare_images
from script_support import load_script, require_linux_x86_64


class OracleTests(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        if not all(shutil.which(tool) for tool in ("cc", "ld")):
            self.skipTest("requires cc and GNU ld")
        temporary = tempfile.TemporaryDirectory(prefix="bald-oracle-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def image(self, name, *, address=0x401000, result=7):
        source = self.root / (name + ".s")
        source.write_text(
            f".text\n.globl _start\n_start: mov ${result},%edi; mov $60,%eax; syscall\n"
            ".data\n.globl datum\n.type datum,@object\n.size datum,4\ndatum: .long 123\n"
            '.section .note.GNU-stack,"",@progbits\n'
        )
        obj, image = source.with_suffix(".o"), self.root / name
        subprocess.run(["cc", "-c", source, "-o", obj], check=True, capture_output=True)
        subprocess.run(["ld", f"-Ttext={address:#x}", obj, "-o", image],
                       check=True, capture_output=True)
        return image

    def test_relocated_layout_requires_execution_but_byte_routes_stay_exact(self):
        original = self.image("original")
        relocated = self.image("relocated", address=0x501000)
        compare_images(relocated, original, byte_identity=False, data_symbols={"datum": 4})
        compare_execution(subprocess.run([relocated], capture_output=True),
                          subprocess.run([original], capture_output=True))
        with self.assertRaisesRegex(Mismatch, "byte-preserving"):
            compare_images(relocated, original, byte_identity=True)
        compare_images(original, original, byte_identity=True)

    def test_matching_metadata_does_not_hide_runtime_corruption(self):
        original, corrupt = self.image("original"), self.image("corrupt", result=8)
        compare_images(corrupt, original, byte_identity=False)
        with self.assertRaisesRegex(Mismatch, "execution differs"):
            compare_execution(subprocess.run([corrupt], capture_output=True),
                              subprocess.run([original], capture_output=True))

    def test_even_matching_crashes_are_findings(self):
        result = subprocess.CompletedProcess([], -11, b"", b"")
        with self.assertRaisesRegex(Mismatch, "signal 11"):
            compare_execution(result, result)

    def test_loader_permissions_remain_observable(self):
        original, corrupt = self.image("original"), self.image("corrupt")
        data = bytearray(corrupt.read_bytes())
        elf = Elf(data)
        index = next(i for i, p in enumerate(elf.segments) if p["type"] == 0x6474E551)
        struct.pack_into("<I", data, elf.phoff + index * elf.phentsize + 4, 7)
        corrupt.write_bytes(data)
        with self.assertRaisesRegex(Mismatch, "loader facts differ"):
            compare_images(corrupt, original, byte_identity=False)

    def test_structural_corruption_is_not_a_layout_difference(self):
        original, corrupt = self.image("original"), self.image("corrupt")
        data = bytearray(corrupt.read_bytes())
        elf = Elf(data)
        section = next(s for s in elf.sections if s["name"] == ".data")
        struct.pack_into("<Q", data, elf.shoff + section["idx"] * elf.shentsize + 32, len(data) * 2)
        corrupt.write_bytes(data)
        with self.assertRaisesRegex(Mismatch, "invalid ELF"):
            compare_images(corrupt, original, byte_identity=False)

    def test_unreadable_headers_are_findings(self):
        original, corrupt = self.image("original"), self.root / "corrupt"
        corrupt.write_bytes(b"\x7fELF")
        with self.assertRaisesRegex(Mismatch, "invalid ELF"):
            compare_images(corrupt, original, byte_identity=False)

    def test_unobserved_integer_data_is_still_checked(self):
        original, corrupt = self.image("original"), self.image("corrupt")
        data = bytearray(corrupt.read_bytes())
        section = next(s for s in Elf(data).sections if s["name"] == ".data")
        data[section["offset"]] ^= 1
        corrupt.write_bytes(data)
        with self.assertRaisesRegex(Mismatch, "data symbol datum differs"):
            compare_images(corrupt, original, byte_identity=False, data_symbols={"datum": 4})

    def test_global_names_cannot_disappear(self):
        original, corrupt = self.image("original"), self.image("corrupt")
        data = corrupt.read_bytes().replace(b"datum\0", b"other\0")
        corrupt.write_bytes(data)
        with self.assertRaisesRegex(Mismatch, "global symbols missing"):
            compare_images(corrupt, original, byte_identity=False)

    def test_fuzzer_counts_replacing_links(self):
        fuzzer = load_script("fuzz-incremental.py")
        self.assertEqual(fuzzer.verdict(b"bald: replace-link: 0.1 ms"), "replace")

    def test_soak_null_links_keep_the_existing_layout_and_bytes(self):
        soak = load_script("soak-incremental.py")
        with mock.patch.object(soak, "ROOT", str(self.root)):
            target = soak.Target("target", 0)
        image = Path(target.dir, "out")
        image.write_bytes(b"original")
        history = [("patch", False), ("null", False), ("full", False),
                   ("replace", True), ("patch", True), ("null", True),
                   ("patch", True), ("full", False), ("patch", False),
                   ("null", False), ("replace", True), ("full", False)]
        for route, expected in history:
            result = subprocess.CompletedProcess([], 0, "", f"bald: {route}-link:")
            with mock.patch.object(soak, "run", return_value=result):
                target.relink(["bald"])
            self.assertEqual(target.replaced, expected)
        def corrupt(*args):
            image.write_bytes(b"changed")
            return subprocess.CompletedProcess([], 0, "", "bald: null-link:")
        with mock.patch.object(soak, "run", side_effect=corrupt), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                target.relink(["bald"])


class LuaOracleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="bald-lua-oracle-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fuzzer = load_script("fuzz-incremental-lua.py")

    def cycle(self, route, *, identical=False, outcomes=None, stderr=None):
        return {
            "stderr": stderr if stderr is not None else f"bald: {route}-link: 0.1 ms",
            "inc": b"retained layout",
            "cold": b"retained layout" if identical else b"scratch layout",
            "outcomes": outcomes or ((0, "same workload\n"), (0, "same workload\n")),
        }

    def run_main(self, cycles):
        root = self.root
        temporary = tempfile.TemporaryDirectory(prefix="session-", dir=root)
        self.addCleanup(temporary.cleanup)
        work = Path(temporary.name)
        sessions = []

        class FakeSession:
            def __init__(self, args, bald):
                self.src = args.lua_src
                self.work = work
                self.files = ["unit.c"]
                self.cc = "cc"
                self.step = -1
                self.compiled = []
                self.runs = []
                self.links = []
                sessions.append(self)

            def compile(self, name):
                self.compiled.append(name)

            def sh(self, command):
                return subprocess.CompletedProcess([], 0, "", "")

            def edit(self):
                self.step += 1
                return "unit.c", f"edit {self.step}"

            def link(self, output, cache):
                self.links.append((output, cache))
                if self.step < 0:
                    return subprocess.CompletedProcess([], 0, "", "")
                cycle = cycles[self.step]
                (self.work / output).write_bytes(cycle[output])
                return subprocess.CompletedProcess([], 0, "", cycle["stderr"] if cache else "")

            def run(self, output):
                self.runs.append((self.step, output))
                return cycles[self.step]["outcomes"][output == "cold"]

        arguments = [
            "fuzz-incremental-lua.py", "--seed", "1", "--steps", str(len(cycles)),
            "--bald", str(root / "bald"), "--lua-src", str(root / "lua"),
            "--work", str(root),
        ]
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", arguments), \
                mock.patch.object(self.fuzzer, "require_tools"), \
                mock.patch.object(self.fuzzer, "resolve_seed", side_effect=lambda args: args), \
                mock.patch.object(self.fuzzer, "Session", FakeSession), \
                contextlib.redirect_stdout(stdout):
            result = self.fuzzer.main()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0].links[0], ("inc", True))
        return result, stdout.getvalue(), sessions[0]

    def test_replace_then_patch_keeps_retained_layout(self):
        result, output, session = self.run_main([self.cycle("replace"), self.cycle("patch")])
        self.assertEqual(result, 0, output)
        self.assertEqual(len(session.runs), 4)
        self.assertIn("replace-link", output)
        self.assertIn("ok 1", output)

    def test_null_links_preserve_replaced_history(self):
        cycles = [self.cycle(route) for route in ("replace", "null", "patch", "null", "patch")]
        result, output, session = self.run_main(cycles)
        self.assertEqual(result, 0, output)
        self.assertEqual(len(session.runs), 2 * len(cycles))

    def test_full_link_restores_strict_patch_checking(self):
        result, output, session = self.run_main([
            self.cycle("replace"), self.cycle("full", identical=True), self.cycle("patch"),
        ])
        self.assertEqual(result, 1, output)
        self.assertEqual(len(session.runs), 6)
        self.assertIn("step 2", output)
        self.assertIn("not byte-identical", output)

    def test_fresh_patch_must_match_scratch_bytes(self):
        result, output, session = self.run_main([self.cycle("patch")])
        self.assertEqual(result, 1, output)
        self.assertEqual(len(session.runs), 2)
        self.assertIn("not byte-identical", output)

    def test_route_uses_full_stderr_before_strategy_truncation(self):
        stderr = "bald: incremental re-place declined: " + "x" * 300 + "\nbald: patch-link: 0.1 ms"
        result, output, _ = self.run_main([self.cycle("patch", stderr=stderr)])
        self.assertEqual(result, 1, output)
        self.assertIn("not byte-identical", output)

    def test_matching_nonzero_exits_are_findings(self):
        for status in (1, -11, 139):
            with self.subTest(status=status):
                outcomes = ((status, "same failure"), (status, "same failure"))
                result, output, session = self.run_main([
                    self.cycle("patch", identical=True, outcomes=outcomes),
                ])
                self.assertEqual(result, 1, output)
                self.assertEqual(len(session.runs), 2)
                self.assertIn("programs failed", output)
                # Failed sessions are intentionally retained by main().
                shutil.rmtree(session.work)

    def test_either_nonzero_exit_is_a_finding(self):
        for outcomes in (((1, "same"), (0, "same")), ((0, "same"), (1, "same"))):
            with self.subTest(outcomes=outcomes):
                result, output, session = self.run_main([
                    self.cycle("patch", identical=True, outcomes=outcomes),
                ])
                self.assertEqual(result, 1, output)
                self.assertIn("programs failed", output)
                shutil.rmtree(session.work)

    def test_execution_mismatch_is_checked_after_replacement(self):
        result, output, session = self.run_main([
            self.cycle("replace"),
            self.cycle("patch", outcomes=((0, "cached"), (0, "scratch"))),
        ])
        self.assertEqual(result, 1, output)
        self.assertEqual(len(session.runs), 4)
        self.assertIn("programs differ", output)

    def test_successful_fresh_patch_accepts_equal_bytes_and_zero_exits(self):
        result, output, session = self.run_main([self.cycle("patch", identical=True)])
        self.assertEqual(result, 0, output)
        self.assertEqual(len(session.runs), 2)
        self.assertIn("ok 1", output)


if __name__ == "__main__":
    unittest.main()
