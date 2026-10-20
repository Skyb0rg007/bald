#!/usr/bin/env python3
"""Required cross-format regressions on Linux; no Apple SDK or PE runner needed.

Run sequentially: another Cargo relink of bald invalidates executable identities
used by its incremental tests. Reject skip-return tests as well as failures.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check(arguments: list[str], environment: dict[str, str]) -> None:
    command = ["cargo", "test", "--profile", "ci-test", "--locked", *arguments]
    result = subprocess.run(command, cwd=ROOT, env=environment,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(result.stdout, end="", flush=True)
    passed = sum(map(int, re.findall(r"test result: ok\. (\d+) passed;", result.stdout)))
    if result.returncode or not passed or re.search(r"\bskip(?:ping)?:", result.stdout, re.I):
        raise SystemExit(f"Required portability test failed or skipped: {command}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="bald-portability-") as temporary:
        root = Path(temporary).resolve()
        physical = root / "physical temp"
        physical.mkdir()
        alias = root / "symlink temp"
        alias.symlink_to(physical, target_is_directory=True)
        environment = dict(os.environ, TMPDIR=str(alias), TMP=str(alias), TEMP=str(alias))
        for arguments in [
            ["-p", "bald-pe-relink-artifact", "--lib", "--", "--nocapture"],
            ["-p", "bald-test-support-base", "--test", "tool_selection", "--", "--nocapture"],
            ["-p", "bald-test-support-elf", "--test", "readelf_formats", "--", "--nocapture"],
            ["-p", "bald-macho", "--test", "linking_regressions", "--",
             "arm64e_final_images_advertise_the_versioned_userland_abi", "--exact", "--nocapture"],
            ["-p", "bald", "--test", "macho_lto_features", "--",
             "apple_bitcode_reports_missing_compatible_backend_without_aborting", "--exact", "--nocapture"],
            ["-p", "bald", "--test", "macho_fast_relink", "--",
             "repeated_edits_reuse_symbol_names_and_keep_the_signature_in_place", "--exact", "--nocapture"],
            ["-p", "bald", "--test", "pe_options_debug", "--",
             "pdb_and_codeview_identity_match", "--exact", "--nocapture"],
        ]:
            check(arguments, environment)
    print("Linux portability regressions passed (no skipped cases).")


if __name__ == "__main__":
    main()
