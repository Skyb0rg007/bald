#!/usr/bin/env python3
"""Rebuild the independent test fixture using black-box LLVM executables only."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
llvm = Path(os.environ.get("LLVM_BIN", "/opt/homebrew/opt/llvm/bin"))
fixture = root / "crates/bald-msvc-demangle/tests/data/independent-unseen.cpp"
with tempfile.TemporaryDirectory(prefix="bald-msvc-fixture-") as temporary:
    objects = []
    for arch in ("x86_64", "i686"):
        output = Path(temporary) / f"{arch}.obj"
        subprocess.run([str(llvm / "clang++"), f"--target={arch}-pc-windows-msvc", "-std=c++20", "-c", str(fixture), "-o", str(output)], check=True)
        objects.append(str(output))
    symbols = subprocess.check_output([str(llvm / "llvm-nm"), "--just-symbol-name", *objects], text=True)
    names = sorted({name for name in symbols.splitlines() if name.startswith("?")})
    output = subprocess.check_output([str(llvm / "llvm-undname"), *names], text=True)
    pairs = []
    for block in output.strip().split("\n\n"):
        mangled, expected = block.splitlines()
        pairs.append(mangled + "\t" + expected + "\n")
    fixture.with_suffix(".tsv").write_text("".join(pairs))
    print(f"Wrote {len(pairs)} independent symbol/output pairs")
