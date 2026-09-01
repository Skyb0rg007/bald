#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Compatibility checks for Wild's old and current run-with formats."""

import tempfile
from pathlib import Path

import bench_rwargs


def check(marker: str) -> None:
    with tempfile.TemporaryDirectory() as directory:
        run_with = Path(directory) / "run-with"
        run_with.write_text(
            f'''#!/usr/bin/env bash
D=$(dirname $BASH_SOURCE)
{marker} \\
  -z \\
  now \\
  -o $OUT \\
  $D/input.o \\
  "$@"
'''
        )
        assert bench_rwargs.argv(str(run_with), ["ld"], "/out") == [
            "ld",
            "-z",
            "now",
            f"{directory}/input.o",
            "-o",
            "/out",
        ]


check('exec $LINKER_WRAPPER "$L"')
check('exec "${L[@]}"')
