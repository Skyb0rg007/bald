#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check discovery oracles against help fixtures and deliberately broken CLIs."""

import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from script_support import load_script


cli = load_script("difftest-cli.py")


class CliAuditTests(unittest.TestCase):
    def test_gnu_help_distinguishes_metavariables_from_prose_and_optional_values(self):
        text = """Options:
  -e ADDRESS, --entry ADDRESS Set start address
  --section-start SECTION=ADDRESS Set address of named section
  --sysroot=<DIRECTORY>       Override the default sysroot location
  --base_file <basefile>      Generate a base file for rebasing
  -G SIZE, --gpsize SIZE      Small data size (if no size, same as --shared)
  --build-id[=STYLE]          Generate build ID note
  --allow-multiple-definition Allow multiple definitions
  --dynamic-list-cpp-typeinfo Use C++ typeinfo dynamic list
  -M, --print-map             Print map file on standard output
"""
        self.assertEqual(cli.gnu_operand_options(text), {
            "-e": 1, "--entry": 1, "--section-start": 1, "--sysroot": 1, "--gpsize": 1,
            "--base-file": 1,
        })

    def test_llvm_multiarg_counts_include_every_operand(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "macho.txt").write_text(
                "# pinned schema\n0 -flag\n1 -map\n2 -joined=\n3 -o\n7 -platform_version\n"
            )
            with mock.patch.object(cli, "SCHEMAS", root):
                options = dict(cli.operand_options(SimpleNamespace(name="macho", schema="macho")))
            self.assertEqual(options["-platform_version"], 3)
            self.assertEqual(options["-map"], 1)
            self.assertEqual(options["-o"], 1)
            self.assertNotIn("-flag", options)
            self.assertNotIn("-joined=", options)

    @unittest.skipIf(os.name == "nt", "stand-in uses a POSIX executable script")
    def test_sweep_collects_all_failures_from_naive_argument_scanners(self):
        with tempfile.TemporaryDirectory(prefix="cli audit '") as work:
            root = Path(work)
            # Deliberately interpret operands as flags, reproducing the class
            # of bugs this sweep is meant to find. Both transport modes run.
            source = f"#!{sys.executable}\n" + '''import pathlib, shlex, sys
args = []
for arg in sys.argv[1:]:
    args.extend(shlex.split(pathlib.Path(arg[1:]).read_text()) if arg.startswith('@') else [arg])
if '--help' in args or '--version' in args:
    print('info that should have been an operand')
    sys.exit(0)
if '--personality=invalid' in args:
    sys.stderr.write("unknown --personality 'invalid'\\n")
    sys.exit(1)
if '-mwasm32' in args:
    sys.stderr.write('unsupported WebAssembly option\\n')
    sys.exit(1)
color = False
for arg in args:
    if arg == '--color-diagnostics=always': color = True
    if arg == '--color-diagnostics=never': color = False
sys.stderr.write(('\\x1b[31m' if color else '') + 'error: rejected\\n')
sys.exit(1)
'''
            for name in ["bald", "bald-elf"]:
                path = root / name
                path.write_text(source)
                path.chmod(0o755)
            driver = SimpleNamespace(name="elf-lld", package="bald-elf", flavor="gnu",
                                     personality="lld", flags=())
            audit = cli.Audit(root, root, 5)
            audit.current = driver
            with mock.patch.object(cli, "operand_options", return_value=[("-o", 1)]):
                audit.operands(driver, root)
            self.assertEqual(audit.invocations, 24)
            for contract in ["operand-does-not-change-color", "operand-does-not-exit-successfully",
                             "operand-does-not-print-info", "operand-does-not-select-personality",
                             "operand-does-not-select-wasm"]:
                findings = [f for f in audit.findings if f["contract"] == contract]
                self.assertTrue(findings, contract)
                self.assertEqual({f["response"] for f in findings}, {False, True})
                self.assertEqual({Path(f["command"][0]).name for f in findings}, {"bald", "bald-elf"})
            self.assertFalse(any(f["contract"] == "no-crash-or-timeout" for f in audit.findings))


if __name__ == "__main__":
    unittest.main()
