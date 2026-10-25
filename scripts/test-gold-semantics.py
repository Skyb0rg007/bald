#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check that semantic accounting and ELF validators reject bad outcomes."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from elf_facts import Elf
from gold_semantic_support import loader
from gold_semantics import gate


class GateTests(unittest.TestCase):
    def test_reference_is_not_required_to_gate_candidate_behavior(self):
        self.assertEqual(gate({"native": {"status": "PASS"}}), 0)
        self.assertEqual(gate({"native": {"status": "FAIL"}}), 1)

    def test_missing_candidate_coverage_is_a_regression(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gate.txt"
            path.write_text("native\ndwarf\n")
            self.assertEqual(gate({"native": {"status": "PASS"}}, path), 1)
            self.assertEqual(gate({"native": {"status": "PASS"}, "dwarf": {"status": "PASS"}}, path), 0)

    def test_update_only_records_observed_passes_and_rejects_empty_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gate.txt"
            self.assertEqual(gate({"a": {"status": "PASS"}, "b": {"status": "FAIL"}}, path, True), 0)
            self.assertEqual(path.read_text(), "a\n")
            with self.assertRaises(SystemExit):
                gate({"b": {"status": "FAIL"}}, path, True)
            path.write_text("")
            with self.assertRaises(SystemExit):
                gate({"a": {"status": "PASS"}}, path)


@unittest.skipUnless(sys.platform == 'linux' and shutil.which("gcc"),
                     "ELF validation controls require a Linux GCC toolchain")
class ElfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        image = Path(cls.directory.name) / "probe"
        subprocess.run(["gcc", "-x", "c", "-", "-o", image], input=b"int main(void){return 0;}", check=True)
        cls.data = image.read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_real_system_linker_output_is_loadable(self):
        loader(Elf(self.data))

    def test_oversize_interpreter_is_rejected(self):
        e = Elf(self.data)
        next(p for p in e.segments if p["type"] == 3)["filesz"] = 4097
        with self.assertRaisesRegex(AssertionError, "pathname limit"):
            loader(e)

    def test_wrong_load_alignment_is_rejected(self):
        e = Elf(self.data)
        next(p for p in e.segments if p["type"] == 1)["vaddr"] += 1
        with self.assertRaisesRegex(AssertionError, "incongruent LOAD"):
            loader(e)

    def test_section_mapping_mismatch_is_rejected(self):
        e = Elf(self.data)
        next(s for s in e.sections if s["name"] == ".text")["offset"] += 1
        with self.assertRaisesRegex(AssertionError, "wrong address"):
            loader(e)

    def test_missing_execute_permission_is_rejected(self):
        e = Elf(self.data)
        for p in e.segments:
            if p["type"] == 1:
                p["flags"] &= ~1
        with self.assertRaisesRegex(AssertionError, "permissions"):
            loader(e)

    def test_unmapped_phdr_is_rejected(self):
        e = Elf(self.data)
        next(p for p in e.segments if p["type"] == 6)["vaddr"] += 4096
        with self.assertRaisesRegex(AssertionError, "AT_PHDR"):
            loader(e)


if __name__ == "__main__":
    unittest.main()
