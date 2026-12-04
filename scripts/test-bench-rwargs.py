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


def check_response_file() -> None:
    """Wild 0.8 writes the arguments to at-0.txt and quotes the exec's."""
    with tempfile.TemporaryDirectory() as directory:
        run_with = Path(directory) / "run-with"
        (Path(directory) / "at-0.txt").write_text('"-z"\n"now"\n"-o"\n"$OUT"\n"$D/input.o"\n')
        run_with.write_text(
            '''#!/usr/bin/env bash
D=$(dirname $BASH_SOURCE)
RSP_0=$(mktemp)
while IFS= read -r LINE || [ -n "$LINE" ]; do
LINE="${LINE//\\$D/$D}"
done < "$D/at-0.txt" > "$RSP_0"
exec "${L[@]}" \\
  @$RSP_0 \\
  '-o' \\
  \'\'"$OUT"\'\'\\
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
        ], bench_rwargs.argv(str(run_with), ["ld"], "/out")


check('exec $LINKER_WRAPPER "$L"')
check('exec "${L[@]}"')
check_response_file()
