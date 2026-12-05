#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Platform-neutral checks for the native Windows benchmark command builder."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("bench_pe", SCRIPT_DIR / "bench-pe.py")
assert SPEC is not None and SPEC.loader is not None
BENCH_PE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = BENCH_PE
SPEC.loader.exec_module(BENCH_PE)


def check_lld_link_default() -> None:
    calls = []
    original = BENCH_PE.reference_lld
    BENCH_PE.reference_lld = lambda flavor: calls.append(flavor) or "/ref/lld-link"
    try:
        assert BENCH_PE.lld_link(None) == Path("/ref/lld-link")
        assert calls == ["lld-link"]
        with tempfile.TemporaryDirectory() as tmp:
            explicit = Path(tmp) / "lld-link.exe"
            explicit.write_bytes(b"")
            assert BENCH_PE.lld_link(explicit) == explicit
        assert calls == ["lld-link"]
    finally:
        BENCH_PE.reference_lld = original
    parsed = BENCH_PE.parser().parse_args(["--candidate", "b.exe", "--lld-link", "x.exe"])
    assert parsed.lld_link == Path("x.exe")


def main() -> None:
    check_lld_link_default()
    assert len(BENCH_PE.comparison_limitations(False)) == 1
    assert "Full-debug application equivalence has not yet been validated" in " ".join(BENCH_PE.comparison_limitations(True))
    root = Path("C:/bench")
    response = root / "inputs.rsp"
    output = root / "out.exe"

    bald = BENCH_PE.Arm("candidate", root / "bald.exe", "bald")
    bald_command = BENCH_PE.link_command(bald, output, response, True, False)
    assert "--no-fork" in bald_command
    assert "--no-gc-sections" in bald_command
    assert "--icf=none" in bald_command
    assert f"--pdb={output.with_suffix('.pdb')}" in bald_command
    assert f"@{response}" == bald_command[-1]

    rad = BENCH_PE.Arm("rad", root / "radlink.exe", "rad")
    rad_command = BENCH_PE.link_command(rad, output, response, True, True)
    assert "/rad_large_pages" in rad_command
    assert "/opt:noref" in rad_command
    assert "/opt:noicf" in rad_command
    assert "/nologo" not in rad_command
    assert "/incremental:no" not in rad_command

    lld = BENCH_PE.Arm("lld", root / "lld-link.exe", "lld")
    lld_command = BENCH_PE.link_command(lld, output, response, False, False)
    assert "/nologo" in lld_command
    assert "/incremental:no" in lld_command
    assert "/opt:noref" in lld_command
    assert "/opt:noicf" in lld_command
    assert not any(str(argument).startswith("/pdb:") for argument in lld_command)

    with tempfile.TemporaryDirectory() as temp:
        executable = Path(temp) / "image.exe"
        outputs = [
            executable,
            Path(f"{executable}.bald-cache"),
            executable.with_suffix(".pdb"),
        ]
        for path in outputs:
            path.write_bytes(b"output")
        cache_directory = Path(f"{executable}.bald-cache.d")
        cache_directory.mkdir()
        (cache_directory / "image.exe.bald-cache").write_bytes(b"cache")
        outputs.append(cache_directory)
        BENCH_PE.remove_outputs(executable)
        assert not any(path.exists() for path in outputs)

    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)
        clang = temp_path / "clang.exe"
        clang.write_bytes(b"fake compiler")
        calls: list[list[str | Path]] = []
        original_run = BENCH_PE.run

        def fake_run(command: list[str | Path], **_kwargs: object) -> tuple[None, str]:
            calls.append(command)
            Path(command[-1]).write_bytes(b"coff")
            return None, ""

        BENCH_PE.run = fake_run
        try:
            paths, metadata = BENCH_PE.prepare_workload(
                temp_path, clang, objects=2, debug_info=False
            )
            assert len(calls) == 3
            assert all(path.is_file() for path in paths)
            assert metadata["objects"] == 2
            calls.clear()
            reused, reused_metadata = BENCH_PE.prepare_workload(
                temp_path, clang, objects=2, debug_info=False
            )
            assert calls == []
            assert reused == paths
            assert reused_metadata == metadata
        finally:
            BENCH_PE.run = original_run

    print("bench-pe harness checks: ok")


if __name__ == "__main__":
    main()
