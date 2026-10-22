#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Validate the cross-suite loader and its observable execution failures."""

from pathlib import Path
import importlib.util
import shutil
import struct
import tempfile
import unittest

from ld64_cross_support import Fixture, Image, audit

spec = importlib.util.spec_from_file_location("ld64_cross", Path(__file__).with_name("difftest-ld64-cross.py"))
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)


def tiny_image(symbol="_main", code=b"\xb8\x2a\0\0\0\xc3", memory=4096):
    """A real x86-64 Mach-O containing `return 42`, readable by llvm-nm."""
    data = bytearray(512)
    struct.pack_into("<8I", data, 0, 0xfeedfacf, 0x1000007, 3, 2, 2, 176, 0, 0)
    struct.pack_into("<II16sQQQQIIII", data, 32, 0x19, 152, b"__TEXT", 0x1000,
                     memory, 0, 512, 7, 5, 1, 0)
    struct.pack_into("<16s16sQQIIIIIIII", data, 104, b"__text", b"__TEXT", 0x1100,
                     len(code), 256, 0, 0, 0, 0x80000400, 0, 0, 0)
    strings = b"\0" + symbol.encode() + b"\0"
    struct.pack_into("<6I", data, 184, 2, 24, 272, 1, 288, len(strings))
    data[256:256 + len(code)] = code
    struct.pack_into("<IBBHQ", data, 272, 1, 0xf, 1, 0, 0x1100)
    data[288:288 + len(strings)] = strings
    return data


class CrossChecks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ld64-cross-check-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def image(self, data):
        path = self.root / "image"
        path.write_bytes(data)
        return Image(path)

    def test_assertion_gate_catches_candidate_regressions_without_a_reference_pass(self):
        expected = self.root / "expected.txt"
        initial = {"lld-also-fails": {"status": "PASS"}, "shared": {"status": "PASS"}}
        self.assertEqual(cross.assertion_gate(self.root, initial, expected, True), 0)
        self.assertEqual(cross.assertion_gate(self.root, initial, expected), 0)
        current = {"lld-also-fails": {"status": "FAIL"}, "shared": {"status": "PASS"}}
        self.assertEqual(cross.assertion_gate(self.root, current, expected), 1)
        self.assertEqual(cross.assertion_gate(self.root, {"shared": {"status": "PASS"}}, expected), 1)
        with self.assertRaises(SystemExit):
            cross.assertion_gate(self.root, {}, expected, True)
        self.assertEqual(expected.read_text(), "lld-also-fails\nshared\n")

    def test_real_macho_code_executes_and_wrong_result_is_rejected(self):
        self.assertIsNotNone(shutil.which("llvm-nm"), "LLVM tools are required")
        image = self.image(tiny_image())
        self.assertEqual(image.runtime("x86_64", 42)["result"], 42)
        with self.assertRaisesRegex(AssertionError, "expected 43"):
            image.runtime("x86_64", 43)

    def test_existing_incremental_entry_default_remains_usable(self):
        image = self.image(tiny_image("_entry"))
        target = audit.Target("test", "macho", "", "x86_64")
        self.assertEqual(audit.native_run(image.path, target, "llvm-nm"), 42)

    def test_wrong_cpu_cannot_count_as_architecture_coverage(self):
        with self.assertRaisesRegex(AssertionError, "CPU type"):
            self.image(tiny_image()).runtime("arm64", 42)

    def test_infinite_loop_is_not_a_successful_execution(self):
        image = self.image(tiny_image(code=b"\xeb\xfe"))
        with self.assertRaisesRegex(RuntimeError, "instruction budget"):
            image.runtime("x86_64", 42)

    def test_system_calls_are_not_treated_as_successful_noops(self):
        image = self.image(tiny_image(code=b"\x0f\x05\xb8\x2a\0\0\0\xc3"))
        with self.assertRaisesRegex(RuntimeError, "OS services"):
            image.runtime("x86_64", 42)

    def test_imports_and_excessive_memory_are_not_silently_emulated(self):
        data = tiny_image()
        struct.pack_into("<IBBHQ", data, 272, 1, 1, 0, 0, 0)
        with self.assertRaisesRegex(AssertionError, "self-contained"):
            self.image(data).runtime("x86_64", 42)
        with self.assertRaisesRegex(AssertionError, "64 MiB"):
            self.image(tiny_image(memory=65 * 1024 * 1024)).runtime("x86_64", 42)

    def test_truncated_tables_are_rejected_before_execution(self):
        data = tiny_image()
        struct.pack_into("<I", data, 204, 99999)
        with self.assertRaisesRegex(AssertionError, "symbol tables exceed file"):
            self.image(data)
        with self.assertRaisesRegex(AssertionError, "load commands exceed file"):
            self.image(tiny_image()[:100])

    def test_source_adaptations_are_explicit_and_do_not_touch_upstream(self):
        original = self.root / "zero-fill"
        original.mkdir()
        text = "#include <stdio.h>\nint main(void){return 0;}\n"
        (original / "test.c").write_text(text)
        fixture = Fixture(original, self.root / "adapted", "arm64")
        self.assertEqual((original / "test.c").read_text(), text)
        self.assertNotIn("stdio.h", (fixture.directory / "source/test.c").read_text())
        self.assertEqual(fixture.adaptations, ["test.c: removed unused stdio.h include"])
        original.rename(self.root / "unreviewed")
        fixture = Fixture(self.root / "unreviewed", self.root / "untouched", "arm64")
        self.assertEqual((fixture.directory / "source/test.c").read_text(), text)
        self.assertEqual(fixture.adaptations, [])


if __name__ == "__main__":
    unittest.main()
