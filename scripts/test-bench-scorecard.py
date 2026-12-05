#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused accounting-boundary checks for the canonical scorecard."""

from __future__ import annotations

import importlib.util
import hashlib
import inspect
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

import bench_manifest
import bench_stats
from script_support import load_script


def load_scorecard():
    path = Path(__file__).with_name("bench-scorecard.py")
    spec = importlib.util.spec_from_file_location("bench_scorecard", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves postponed annotations through sys.modules.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def check_cgroup_accounting(scorecard) -> None:
    try:
        parent = scorecard.parent_cgroup()
        cgroup = parent / f"bscore-test-{os.getpid()}"
        cgroup.mkdir()
    except (OSError, SystemExit) as error:
        print(f"skipping: real cgroup accounting checks unavailable ({error})")
        return

    try:
        with tempfile.TemporaryFile() as error_file:
            result = scorecard.Runner.fork_exec(
                ["/bin/sleep", "0.02"],
                Path("/"),
                scorecard.bench_env.cold_link_environment(),
                cgroup,
                error_file.fileno(),
            )
        (rc, wall_ms, completion_ms, drained, cpu_us, _, _,
         peak_rss, cgroup_memory_start, cgroup_memory_peak) = result
        assert rc == 0 and drained
        assert 10.0 <= wall_ms < 1000.0, wall_ms
        assert completion_ms >= wall_ms
        assert 0 < peak_rss < 8 * 1024 * 1024, peak_rss
        # This catches charging the forked Python child's setup to the sample.
        assert cpu_us < 20_000, cpu_us
        if cgroup_memory_start is not None:
            assert cgroup_memory_peak is not None
            assert cgroup_memory_peak >= cgroup_memory_start

        # A driver holding a large report must not charge tearing down its
        # Python image to each linker. Observe the blocked launcher's resident
        # set at the release boundary, before it replaces itself with sleep.
        payload = bytearray(64 << 20)
        for offset in range(0, len(payload), 4096):
            payload[offset] = 1
        ready_rss = []
        write = os.write

        def observe_release(fd, data):
            if data in (b"G", b"G\n"):
                pids = (cgroup / "cgroup.procs").read_text().split()
                assert len(pids) == 1, pids
                status = Path(f"/proc/{pids[0]}/status").read_text()
                resident = next(line for line in status.splitlines()
                                if line.startswith("VmRSS:"))
                ready_rss.append(int(resident.split()[1]) * 1024)
            return write(fd, data)

        with mock.patch.object(scorecard.os, "write", observe_release):
            with tempfile.TemporaryFile() as error_file:
                result = scorecard.Runner.fork_exec(
                    ["/bin/sleep", "0.02"], Path("/"),
                    scorecard.bench_env.cold_link_environment(), cgroup,
                    error_file.fileno(),
                )
        assert payload[0] == 1
        assert result[0] == 0 and result[3]
        assert len(ready_rss) == 1 and 0 < ready_rss[0] < 8 << 20, ready_rss

        descendant = cgroup.parent / f"bscore-test-descendant-{os.getpid()}"
        descendant.mkdir()
        try:
            with tempfile.TemporaryFile() as error_file:
                result = scorecard.Runner.fork_exec(
                    [
                        sys.executable,
                        "-c",
                        ("import os,time; pid=os.fork(); "
                         "time.sleep(0.04) if pid==0 else None; "
                         "os._exit(0)"),
                    ],
                    Path("/"),
                    scorecard.bench_env.cold_link_environment(),
                    descendant,
                    error_file.fileno(),
                )
            rc, wall_ms, completion_ms, drained, *_ = result
            assert rc == 0 and drained
            assert completion_ms >= wall_ms + 15.0, (wall_ms, completion_ms)
        finally:
            kill = descendant / "cgroup.kill"
            if (descendant / "cgroup.procs").read_text().strip() and kill.exists():
                kill.write_text("1")
                scorecard.bench_manifest.drain_cgroup(descendant)
            scorecard.remove_cgroup(descendant)
    finally:
        kill = cgroup / "cgroup.kill"
        if (cgroup / "cgroup.procs").read_text().strip() and kill.exists():
            kill.write_text("1")
            scorecard.bench_manifest.drain_cgroup(cgroup)
        scorecard.remove_cgroup(cgroup)


def main() -> None:
    scorecard = load_scorecard()
    assert scorecard.HEADLINE_THREADS == 4
    command_parameters = inspect.signature(scorecard.command).parameters
    runner_parameters = inspect.signature(scorecard.Runner.run).parameters
    assert "incremental" not in command_parameters
    assert "incremental" not in runner_parameters
    assert "args_override" not in runner_parameters
    assert "out_override" not in runner_parameters
    assert scorecard.WILD == scorecard.WILD_REPO / "target" / "release" / "wild"
    assert scorecard.MOLD.name == "mold"
    assert "pgo" not in str(scorecard.MOLD).lower()
    with tempfile.TemporaryDirectory() as temporary_text:
        bench = Path(temporary_text)
        for name in ["dso-rel/score.expected", "archive-density/main01.expected",
                     "archive-density/main25.expected", "archive-density/main100.expected"]:
            path = bench / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("23\n")
        with mock.patch.object(scorecard, "BENCH", bench):
            matrix = {workload.name: workload for workload in scorecard.workload_matrix()}
            custom = matrix["custom-sections"]
    assert custom.population == "held-out"
    assert custom.verify == ("exit-sections", 23)
    for name, check in (("zed-debug", "help"), ("bevy-dylib", "bevy-dylib"),
                        ("mold-debug", "version")):
        app = matrix[name]
        assert app.population == "held-out"
        assert app.verify == (check, None)
        assert app.run_with is not None and app.run_with.parent.name == name
        assert "bench-apps.py" in app.capture_tool
    assert "--no-gc-sections" in custom.args
    # Wild defaults to GC, so absence of --gc-sections is not a no-GC contract.
    nogc = matrix["w6-nogc"]
    assert nogc.args[-1] == "--no-gc-sections"
    assert "--no-gc-sections" not in matrix["w8-gc"].args
    for linker in scorecard.LINKERS:
        argv = scorecard.command(linker, nogc, Path("/tmp/nogc.out"), 4)
        assert argv.index("--no-gc-sections") > next(
            i for i, argument in enumerate(argv) if argument.startswith("@")
        )
    with tempfile.TemporaryDirectory() as temporary_text:
        elf = Path(temporary_text) / "fixture.elf"
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[60:62] = (17).to_bytes(2, "little")
        elf.write_bytes(header)
        assert scorecard.elf_section_count(elf) == 17
        header[60:62] = b"\0\0"
        header[40:48] = (64).to_bytes(8, "little")
        elf.write_bytes(header + bytes(32) + (65540).to_bytes(8, "little"))
        assert scorecard.elf_section_count(elf) == 65540
    assert scorecard.reference_toolchain().count(".") == 2
    saved = dict(os.environ)
    try:
        os.environ.update({
            "MAKEFLAGS": "--jobserver-auth=3,4",
            "CARGO_MAKEFLAGS": "--jobserver-auth=5,6",
            "BALD_CACHE": "1",
            "BALD_THREADS": "7",
            "WILD_THREADS": "9",
            "RELD_ENGINE": "lld",
            "MIMALLOC_PURGE_DELAY": "0",
            "LD_PRELOAD": "/does/not/exist.so",
        })
        environment = scorecard.bench_env.cold_link_environment()
        for key in (
            "MAKEFLAGS", "CARGO_MAKEFLAGS", "BALD_THREADS", "WILD_THREADS",
            "RELD_ENGINE",
            "MIMALLOC_PURGE_DELAY", "LD_PRELOAD",
        ):
            assert key not in environment
        assert environment["BALD_CACHE"] == "0"
        if sys.platform.startswith("linux"):
            assert scorecard.filesystem_type(Path("/tmp"))
    finally:
        os.environ.clear()
        os.environ.update(saved)

    check_cgroup_accounting(scorecard)

    ratio, low, high = bench_stats.paired_ratio(
        [10.0, 20.0, 40.0], [20.0, 40.0, 80.0], "exact", bootstraps=200
    )
    reverse, _, _ = bench_stats.paired_ratio(
        [20.0, 40.0, 80.0], [10.0, 20.0, 40.0], "reverse", bootstraps=200
    )
    assert ratio == low == high == 2.0
    assert math.isclose(reverse, 1.0 / ratio)
    aggregate, aggregate_low, aggregate_high = bench_stats.aggregate_paired_ratio(
        [([10.0, 20.0, 40.0], [20.0, 40.0, 80.0])],
        "aggregate-exact",
        bootstraps=200,
    )
    assert aggregate == aggregate_low == aggregate_high == 2.0
    orders = bench_stats.balanced_pair_orders(15, "orders")
    assert orders == bench_stats.balanced_pair_orders(15, "orders")
    assert abs(orders.count("AB") - orders.count("BA")) == 1

    arms = ("bald", "wild", "mold")
    for round_count in range(1, 20):
        scheduled = bench_stats.balanced_arm_orders(arms, round_count, "sizes")
        assert len(scheduled) == round_count
        assert all(set(order) == set(arms) for order in scheduled)
    arm_orders = bench_stats.balanced_arm_orders(arms, 15, "arm-orders")
    assert arm_orders == bench_stats.balanced_arm_orders(arms, 15, "arm-orders")
    assert all(set(order) == set(arms) for order in arm_orders)
    for position in range(len(arms)):
        counts = [sum(order[position] == arm for order in arm_orders) for arm in arms]
        assert max(counts) - min(counts) <= 1
    for left_index, left in enumerate(arms):
        for right in arms[left_index + 1:]:
            left_first = sum(order.index(left) < order.index(right) for order in arm_orders)
            assert abs(left_first - (len(arm_orders) - left_first)) <= 1

    workload = scorecard.Workload(
        "command-test", "test", Path("/tmp"), ("input.o",), ("exit", 0), True
    )
    wild_command = scorecard.command(
        "wild", workload, Path("/tmp/wild.out"), 4
    )
    assert "--thread-count=4" in wild_command
    bald_command = scorecard.command(
        "bald", workload, Path("/tmp/bald.out"), 4
    )
    assert "--incremental" not in bald_command
    mold_command = scorecard.command(
        "mold", workload, Path("/tmp/mold.out"), 4, no_fork=True
    )
    assert mold_command[:3] == [str(scorecard.MOLD), "--no-fork", "--threads=4"]

    class FakeRunner:
        def run(self, linker, _workload, _tag, _threads=None, **_kwargs):
            wall = {"bald": 10.0, "wild": 20.0, "mold": 40.0}[linker]
            return scorecard.Sample(
                wall, wall, wall, wall, 0.0, wall, None, None, 1.0
            )

    with mock.patch.object(scorecard.bench_host, "wait_for_quiet_host", return_value=0.0):
        cell = scorecard.benchmark_cell(FakeRunner(), workload, 3, None, "test")
        fixed_cell = scorecard.benchmark_cell(
            FakeRunner(), workload, 3, scorecard.HEADLINE_THREADS, "headline"
        )
        clear = scorecard.benchmark_cell(
            FakeRunner(), workload, scorecard.HEADLINE_ROUNDS, scorecard.HEADLINE_THREADS, "clear"
        )
    assert math.isclose(cell["comparisons"]["wild"]["speedup_over_bald"], 2.0)
    assert math.isclose(cell["comparisons"]["mold"]["speedup_over_bald"], 4.0)
    assert math.isclose(cell["comparisons"]["wild"]["speedup_over_bald"], 2.0)
    mold_aggregate = scorecard.aggregate_speedup([cell], "test", "mold")
    assert math.isclose(mold_aggregate["geomean_over_bald"], 4.0)
    assert fixed_cell["threads"] == 4
    # A clear row stops after its first balanced block of four rounds.
    assert (clear["rounds"], clear["max_rounds"]) == (4, scorecard.HEADLINE_ROUNDS)
    assert all(sorted(order) == sorted(scorecard.LINKERS) for order in clear["arm_orders"])
    assert {order[0] for order in clear["arm_orders"]} == set(scorecard.LINKERS)

    with tempfile.TemporaryDirectory() as temporary_text:
        temporary = Path(temporary_text)
        if sys.platform == "linux":
            trace = temporary / "true.strace"
            rc, diagnostic, inputs = bench_manifest.trace_command_inputs(
                ["/bin/true"],
                cwd=Path("/"),
                environment=scorecard.bench_env.cold_link_environment(),
                trace=trace,
            )
            assert rc == 0, diagnostic
            assert inputs and all(path.is_file() for path in inputs)

        pgo_key = load_script("pgo-training-key.py")
        library = temporary / "libexample.so"
        response = temporary / "link.rsp"
        library.write_bytes(b"first")
        response.write_text(f"-L{temporary} -lexample\n")

        def response_digest() -> str:
            digest = hashlib.sha256()
            pgo_key.update_response(digest, response, temporary, set())
            return digest.hexdigest()

        before = response_digest()
        library.write_bytes(b"second")
        assert response_digest() != before

        identity = bench_manifest.file_identities([library])
        library.write_bytes(b"third!")
        assert bench_manifest.changed_file_identities(identity) == [str(library.resolve())]

        repository = temporary / "repository"
        repository.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repository, check=True)
        tracked = repository / "recipe.sh"
        tracked.write_text("#!/bin/sh\nexit 0\n")
        subprocess.run(["git", "add", "recipe.sh"], cwd=repository, check=True)
        source_before = bench_manifest.source_tree_fingerprint(repository)
        tracked.chmod(0o755)
        assert bench_manifest.source_tree_fingerprint(repository) != source_before
        generated = repository / "generated"
        generated.mkdir()
        artifact = generated / "artifact"
        artifact.write_text("one")
        excluded_before = bench_manifest.source_tree_fingerprint(
            repository, excluded_roots=(generated,)
        )
        artifact.write_text("two")
        assert bench_manifest.source_tree_fingerprint(
            repository, excluded_roots=(generated,)
        ) == excluded_before

    check_capture_machine(scorecard)
    print("bench-scorecard: OK")


def check_capture_machine(scorecard) -> None:
    """A capture's architecture is its first object file's ELF machine."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[18:20] = (183).to_bytes(2, "little")
        (root / "input.o").write_bytes(bytes(header))
        run_with = root / "run-with"
        run_with.write_text('#!/usr/bin/env bash\nD=$(dirname $BASH_SOURCE)\n'
                            'exec "${L[@]}" \\\n  -shared \\\n  $D/input.o \\\n  "$@"\n')
        assert scorecard.capture_machine(run_with) == scorecard.HOST_MACHINES["aarch64"]
        (root / "input.o").unlink()
        assert scorecard.capture_machine(run_with) is None


if __name__ == "__main__":
    main()
