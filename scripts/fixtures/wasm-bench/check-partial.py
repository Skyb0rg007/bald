#!/usr/bin/env python3
"""Finalize a measured relocatable object outside timing, then run its contract."""
from pathlib import Path
import subprocess
import sys
import tempfile

lld, node, checker, object_file, expected = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix='wasm-partial-check-') as tmp:
    output = Path(tmp)/'final.wasm'
    subprocess.run([lld, '--no-entry', '--export=result', object_file, '-o', str(output)], check=True)
    subprocess.run([node, checker, str(output), expected], check=True)
