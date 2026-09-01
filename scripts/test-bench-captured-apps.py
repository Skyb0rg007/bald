#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused tests for captured-application corpus discovery."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def load_benchmark_module():
    path = Path(__file__).with_name("bench-captured-apps.py")
    spec = importlib.util.spec_from_file_location("bench_captured_apps", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BENCHMARK = load_benchmark_module()


def add_capture(
    root: Path,
    *,
    project: str,
    binary: str,
    recorded_unix_ns: int,
    preserved: bool,
    argument_count: int = 120,
    compile_source: bool = False,
    lto_arguments: tuple[str, ...] = (),
    capture_subdir: str = "",
) -> Path:
    capture_dir = root / "projects" / project / "capture" / capture_subdir
    capture_dir.mkdir(parents=True, exist_ok=True)
    input_path = capture_dir / "input.o"
    input_path.write_bytes(b"object")
    output_path = capture_dir / binary
    output_path.write_bytes(b"existing captured output")
    arguments = [str(input_path)] * argument_count
    if compile_source:
        source_path = capture_dir / "main.cpp"
        source_path.write_text("int main() { return 0; }\n", encoding="utf-8")
        arguments.append(source_path.name)
    capture_path = capture_dir / f"compiler-{binary}-{recorded_unix_ns}.json"
    capture_path.write_text(
        json.dumps(
            {
                "schema": "bald.compiler-capture",
                "version": 1,
                "recorded_unix_ns": recorded_unix_ns,
                "compiler": "/usr/bin/cc",
                "cwd": str(capture_dir),
                "arguments": (
                    arguments + list(lto_arguments) + ["-o", str(output_path)]
                ),
                "output": str(output_path),
                "link": True,
                "preserved_input_directory": (
                    str(capture_dir / "preserved") if preserved else None
                ),
            }
        ),
        encoding="utf-8",
    )
    return capture_path


def main() -> None:
    assert BENCHMARK.logical_project_name("008-pueue") == "pueue"
    assert BENCHMARK.logical_project_name("pueue") == "pueue"
    assert BENCHMARK.logical_binary_name("pueued-0123456789abcdef") == "pueued"
    assert BENCHMARK.replay_arguments([
        "old.o", "-o", "old", "-B", "/old", "-fuse-ld=lld", "new.o"
    ]) == ["old.o", "new.o"]
    command, cwd = BENCHMARK.compiler_command(
        {
            "compiler": "/usr/bin/cc",
            "cwd": "/tmp",
            "arguments": ["old.o", "-oold", "-B/old", "-fuse-ld", "lld"],
        },
        Path("/new/linker"),
        Path("/new/output"),
    )
    assert command == [
        "/usr/bin/cc",
        "-B/new/linker",
        "old.o",
        "-o",
        "/new/output",
    ]
    assert cwd == Path("/tmp")
    assert BENCHMARK.recorded_output(
        ["a.o", "-o", "out"], Path("/work")
    ) == Path("/work/out")
    assert BENCHMARK.recorded_output(
        ["--output=/tmp/out", "a.o"], Path("/work")
    ) == Path("/tmp/out").resolve()
    assert BENCHMARK.reroute_output(
        ["ld", "a.o", "-o", "/old/out"], Path("/new/out")
    ) == ["ld", "a.o", "-o", "/new/out"]
    assert BENCHMARK.reroute_output(
        ["ld", "--output=/old/out", "a.o"], Path("/new/out")
    ) == ["ld", "--output=/new/out", "a.o"]

    lto_cases = [
        ([], "non-lto", None),
        (["-fno-fat-lto-objects"], "non-lto", None),
        (["-flto"], "full-lto", "-flto"),
        (["-flto=full"], "full-lto", "-flto=full"),
        (["-flto=auto"], "full-lto", "-flto=auto"),
        (["-flto=jobserver"], "full-lto", "-flto=jobserver"),
        (["-flto=12"], "full-lto", "-flto=12"),
        (["-flto=thin"], "thin-lto", "-flto=thin"),
        (["-flto=thin", "-fno-lto"], "non-lto", "-fno-lto"),
        (["-fno-lto", "-flto=thin"], "thin-lto", "-flto=thin"),
        (["-flto=future-mode"], "unknown-lto", "-flto=future-mode"),
        (["-flto=0"], "unknown-lto", "-flto=0"),
    ]
    for arguments, expected_stratum, expected_policy in lto_cases:
        classification = BENCHMARK.classify_lto({"arguments": arguments})
        assert classification["stratum"] == expected_stratum
        assert classification["policy_argument"] == expected_policy
        assert classification["evidence"] == [
            argument
            for argument in arguments
            if argument == "-fno-lto"
            or argument == "-flto"
            or argument.startswith("-flto=")
        ]

    saved = dict(os.environ)
    try:
        os.environ.update({
            "MAKEFLAGS": "--jobserver-auth=3,4",
            "BALD_THREADS": "7",
            "MIMALLOC_PURGE_DELAY": "0",
        })
        environment = BENCHMARK.controlled_environment()
        assert "MAKEFLAGS" not in environment
        assert "BALD_THREADS" not in environment
        assert "MIMALLOC_PURGE_DELAY" not in environment
        assert environment["BALD_CACHE"] == "0"
    finally:
        os.environ.clear()
        os.environ.update(saved)

    with tempfile.TemporaryDirectory() as temporary_text:
        temporary = Path(temporary_text)
        first = temporary / "first"
        second = temporary / "second"
        roots_file = temporary / "capture-roots.txt"
        roots_file.write_text(
            f"# durable corpus populations\n{first}\nsecond\n{first}\n\n",
            encoding="utf-8",
        )
        assert BENCHMARK.capture_roots([], [roots_file]) == [
            first.resolve(),
            second.resolve(),
        ]
        assert BENCHMARK.capture_roots([second], [roots_file]) == [
            second.resolve(),
            first.resolve(),
        ]
        first_capture = add_capture(
            first,
            project="001-example",
            binary="example-0123456789abcdef",
            recorded_unix_ns=20,
            preserved=False,
        )
        second_capture = add_capture(
            second,
            project="example",
            binary="example-fedcba9876543210",
            recorded_unix_ns=10,
            preserved=True,
        )
        thin_capture = add_capture(
            second,
            project="example",
            binary="example-1111111111111111",
            recorded_unix_ns=11,
            preserved=True,
            lto_arguments=("-flto=thin",),
            capture_subdir="thin",
        )
        add_capture(
            first,
            project="002-other",
            binary="helper",
            recorded_unix_ns=30,
            preserved=True,
            argument_count=12,
        )
        add_capture(
            first,
            project="002-other",
            binary="ephemeral-sibling",
            recorded_unix_ns=40,
            preserved=False,
        )
        add_capture(
            first,
            project="003-compile-link",
            binary="compile-link",
            recorded_unix_ns=50,
            preserved=True,
            compile_source=True,
        )

        workloads = BENCHMARK.discover_many([first, second])
        assert [
            (
                row["project_id"],
                BENCHMARK.logical_binary_name(row["binary"]),
                row["lto_stratum"],
            )
            for row in workloads
        ] == [
            ("example", "example", "non-lto"),
            ("example", "example", "thin-lto"),
            ("other", "helper", "non-lto"),
        ]
        example = workloads[0]
        assert Path(example["capture_path"]) == second_capture
        assert Path(example["capture_path"]) != first_capture
        assert example["capture_root"] == str(second.resolve())
        assert example["direct_file_count"] == 120
        assert example["direct_input_bytes"] == 120 * len(b"object")
        assert example["lto_mode"] is None
        assert example["lto_stratum"] == "non-lto"
        assert example["lto_evidence"] == []
        thin = workloads[1]
        assert Path(thin["capture_path"]) == thin_capture
        assert thin["lto_mode"] == "-flto=thin"
        assert thin["lto_stratum"] == "thin-lto"
        assert thin["lto_evidence"] == ["-flto=thin"]
        assert not any(
            row["binary"] == "ephemeral-sibling" for row in workloads
        )
        assert not any(row["binary"] == "compile-link" for row in workloads)

        # Root order is the stable final tie-breaker when the records are equal.
        third = temporary / "third"
        add_capture(
            third,
            project="example",
            binary="example-aaaaaaaaaaaaaaaa",
            recorded_unix_ns=10,
            preserved=True,
        )
        workloads = BENCHMARK.discover_many([second, third])
        assert Path(workloads[0]["capture_path"]) == second_capture

        export_capture = add_capture(
            first,
            project="exporting-app",
            binary="exporting-app",
            recorded_unix_ns=60,
            preserved=True,
        )
        exporting = BENCHMARK.discover(first)[-1]
        exporting["capture"]["arguments"].append("-rdynamic")
        reason = BENCHMARK.comparison_exclusion(
            exporting,
            name_a="PGO Wild",
            linker_a=Path("/tmp/linker-a"),
            name_b="Bald",
            linker_b=Path("/tmp/linker-b"),
        )
        assert reason is not None and "export-dynamic" in reason
        assert BENCHMARK.exclusion_record(exporting, reason)["capture_path"] == str(
            export_capture
        )
        assert BENCHMARK.comparison_exclusion(
            exporting,
            name_a="old Bald",
            linker_a=Path("/tmp/old-bald"),
            name_b="new Bald",
            linker_b=Path("/tmp/new-bald"),
        ) is None
        exporting["capture"]["arguments"].remove("-rdynamic")
        exporting["capture"]["arguments"].append("-Wl,-E,--gc-sections")
        assert BENCHMARK.comparison_exclusion(
            exporting,
            name_a="A",
            linker_a=Path("/tmp/wild-pgo-driver"),
            name_b="Bald",
            linker_b=Path("/tmp/bald-driver"),
        ) is not None
        exporting["capture"]["arguments"].remove("-Wl,-E,--gc-sections")
        assert BENCHMARK.comparison_exclusion(
            exporting,
            name_a="A",
            linker_a=Path("/tmp/wild-pgo-driver"),
            name_b="Bald",
            linker_b=Path("/tmp/bald-driver"),
        ) is None

        # A dynamic list costs Wild its listed symbols only under LTO, where
        # the plugin internalizes what the linker does not claim as a root.
        # A non-LTO dynamic-list link stays comparable.
        wild_arms = {
            "name_a": "A",
            "linker_a": Path("/tmp/wild-pgo-driver"),
            "name_b": "Bald",
            "linker_b": Path("/tmp/bald-driver"),
        }
        exporting["capture"]["arguments"].append("-Wl,--dynamic-list=/tmp/ps.list")
        assert BENCHMARK.comparison_exclusion(exporting, **wild_arms) is None
        exporting["capture"]["arguments"].append("-flto=auto")
        reason = BENCHMARK.comparison_exclusion(exporting, **wild_arms)
        assert reason is not None and "dynamic-list" in reason
        assert (
            BENCHMARK.comparison_exclusion(
                exporting,
                name_a="old Bald",
                linker_a=Path("/tmp/old-bald"),
                name_b="new Bald",
                linker_b=Path("/tmp/new-bald"),
            )
            is None
        )
        exporting["capture"]["arguments"].remove("-flto=auto")
        exporting["capture"]["arguments"].remove("-Wl,--dynamic-list=/tmp/ps.list")
        exporting["capture"]["arguments"].append(
            "-Wl,--export-dynamic-symbol=ps_getpid"
        )
        exporting["capture"]["arguments"].append("-flto")
        reason = BENCHMARK.comparison_exclusion(exporting, **wild_arms)
        assert reason is not None and "dynamic-list" in reason
        exporting["capture"]["arguments"].remove("-flto")
        exporting["capture"]["arguments"].remove(
            "-Wl,--export-dynamic-symbol=ps_getpid"
        )

        # Exercise the accounting path end to end: the compiler runs only in
        # the untimed probe, while the measured call reuses the captured ld
        # argv and still produces a valid ELF output.
        direct = temporary / "direct"
        direct.mkdir()
        source = direct / "main.c"
        source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        obj = direct / "main.o"
        target_arguments: list[str] = []
        linker = Path("/usr/bin/ld")
        if sys.platform == "darwin":
            target_arguments = ["--target=x86_64-linux-gnu", "-nostdlib"]
            linker_text = shutil.which("ld.lld")
            assert linker_text is not None, "ld.lld is required for the ELF probe on macOS"
            linker = Path(linker_text)
        subprocess.run(
            ["cc", *target_arguments, "-c", str(source), "-o", str(obj)],
            check=True,
        )
        driver = direct / "driver"
        driver.mkdir()
        driver_linker = driver / "ld"
        if sys.platform == "darwin":
            driver_linker.write_text(
                f"#!/bin/sh\nexec {shlex.quote(str(linker))} \"$@\"\n",
                encoding="utf-8",
            )
            driver_linker.chmod(0o755)
        else:
            driver_linker.symlink_to(linker)
        output = direct / "output"
        saved_path = os.environ.get("PATH")
        if shutil.which("strace") is None:
            trace_tools = direct / "trace-tools"
            trace_tools.mkdir()
            tracer = trace_tools / "strace"
            tracer.write_text(
                """#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
import os
import sys
from pathlib import Path

arguments = sys.argv[1:]
trace = Path(arguments[arguments.index("-o") + 1])
command = arguments[arguments.index("--") + 1:]
opened = []
for argument in command:
    path = Path(argument)
    if path.is_file():
        opened.append(path.resolve())
trace.write_text("".join(
    f'openat(AT_FDCWD, "{path}", O_RDONLY) = 3<{path}>\\n'
    for path in opened
))
os.execve(command[0], command, os.environ)
""",
                encoding="utf-8",
            )
            tracer.chmod(0o755)
            os.environ["PATH"] = f"{trace_tools}{os.pathsep}{saved_path or ''}"
        try:
            invocation, valid, _, diagnostic = BENCHMARK.probe_invocation(
                driver=driver,
                capture={
                    "compiler": "/usr/bin/cc",
                    "cwd": str(direct),
                    "arguments": [
                        *target_arguments,
                        str(obj),
                        "-o",
                        str(direct / "captured"),
                    ],
                },
                output=output,
                probe_root=direct / "probe",
                timeout=30,
            )
        finally:
            if saved_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = saved_path
        assert valid and invocation is not None, diagnostic
        assert str(obj.resolve()) in invocation["input_files"]
        assert invocation["input_manifest_sha256"]
        elapsed, valid, size, diagnostic = BENCHMARK.run_one(
            invocation=invocation,
            output=output,
            timeout=30,
        )
        assert elapsed > 0 and valid and size > 0, diagnostic

        serialized = BENCHMARK.serializable({
            "project": "project",
            "project_id": "project",
            "binary": "program-0123456789abcdef",
            "lto_stratum": "non-lto",
            "a_ms": [10.0, 20.0, 40.0],
            "b_ms": [20.0, 40.0, 80.0],
            "a_output_bytes": [1, 1, 1],
            "b_output_bytes": [1, 1, 1],
            "errors": [],
            "_invocation_a": invocation,
            "_invocation_b": invocation,
        })
        assert serialized["paired_b_over_a"] == 2.0
        assert serialized["paired_b_over_a_ci95"] == [2.0, 2.0]
        assert serialized["a_invocation"]["input_manifest_sha256"]

        cached_output = direct / "cached-output"
        cached = BENCHMARK.cached_invocation(
            serialized["a_invocation"], driver=driver, output=cached_output
        )
        assert cached["command"][0] == str((driver / "ld").resolve())
        assert BENCHMARK.recorded_output(
            cached["command"], cached["cwd"]
        ) == cached_output.resolve()
        elapsed, valid, size, diagnostic = BENCHMARK.run_one(
            invocation=cached,
            output=cached_output,
            timeout=30,
        )
        assert elapsed > 0 and valid and size > 0, diagnostic

        strata = BENCHMARK.summarize_lto_strata([
            serialized,
            {
                "project_id": "thin-project",
                "binary": "thin-program",
                "lto_stratum": "thin-lto",
                "a_ms": [8.0, 8.0, 8.0],
                "b_ms": [4.0, 4.0, 4.0],
                "paired_b_over_a": 0.5,
            },
            {
                "project_id": "full-project",
                "binary": "full-program",
                "lto_stratum": "full-lto",
                "a_ms": [5.0, 5.0, 5.0],
                "b_ms": [10.0, 10.0, 10.0],
                "paired_b_over_a": 2.0,
            },
        ])
        assert list(strata) == list(BENCHMARK.LTO_STRATA)
        assert strata["non-lto"]["b_over_a_geomean"] == 2.0
        assert strata["thin-lto"]["b_over_a_geomean"] == 0.5
        assert strata["thin-lto"]["b_wins"] == 1
        assert strata["full-lto"]["b_over_a_geomean"] == 2.0
        assert strata["unknown-lto"]["candidates"] == 0
        assert strata["unknown-lto"]["b_over_a_geomean"] is None
        summary = BENCHMARK.report_summary(
            [serialized], excluded=3, unavailable=0
        )
        assert summary["candidates"] == 1
        assert summary["excluded"] == 3
        assert summary["aggregate_policy"] == (
            "no cross-LTO-stratum latency aggregate"
        )
        assert "b_over_a_geomean" not in summary
        assert "b_over_a_geomean_ci95" not in summary
        assert "b_over_a_median" not in summary
        assert "b_wins" not in summary

    print("bench-captured-apps: OK")


if __name__ == "__main__":
    main()
