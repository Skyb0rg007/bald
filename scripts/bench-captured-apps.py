#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Paired A/B over final application links in compiler-capture corpora.

The capture population is intentionally external to the repository: complete
Rust application links preserve gigabytes of inputs. This driver discovers
the substantial final executables, uses one untimed compiler probe per arm to
recover the driver's exact linker argv, rotates workload and arm order between
rounds, validates every fresh output as ELF, and retains all raw samples in
JSON. Timed samples exec the selected linker directly: neither Python nor
compiler-driver setup is in the measurement. The untimed probe traces and
content-addresses every regular file opened by the linker, so resolved
libraries, linker scripts, plugins, and thin-archive members remain auditable.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import random
import re
import shutil
import statistics
from typing import Any

import bench_exec
import bench_env
import bench_manifest
import bench_stats


CAPTURE_SCHEMA = "bald.compiler-capture"
LTO_STRATA = ("non-lto", "thin-lto", "full-lto", "unknown-lto")
RUST_ARTIFACT_HASH = re.compile(r"-[0-9a-f]{16}$")
NUMBERED_PROJECT = re.compile(r"^[0-9]+-")
SOURCE_SUFFIXES = {
    ".c", ".cc", ".cp", ".cpp", ".cxx", ".c++",
    ".m", ".mm", ".s", ".sx",
    ".f", ".for", ".ftn", ".f90", ".f95", ".f03", ".f08",
    ".go", ".rs", ".i", ".ii",
}
SCRUBBED_ENVIRONMENT = set(bench_env.SCRUB_EXACT) | {
    "CARGO_ENCODED_RUSTFLAGS", "CARGO_MAKEFLAGS", "CC", "CFLAGS",
    "COLLECT_GCC", "COLLECT_GCC_OPTIONS", "COMPILER_PATH", "CPATH",
    "CPLUS_INCLUDE_PATH", "CXX", "CXXFLAGS", "GCC_EXEC_PREFIX",
    "GLIBC_TUNABLES", "GOMP_CPU_AFFINITY", "LD_BIND_NOW", "LD_LIBRARY_PATH",
    "LD_PRELOAD", "LIBRARY_PATH", "MAKEFLAGS", "MALLOC_ARENA_MAX",
    "MALLOC_CONF", "MFLAGS", "NUM_JOBS", "OMP_NUM_THREADS", "OMP_PLACES",
    "OMP_PROC_BIND", "RAYON_NUM_THREADS", "RUSTFLAGS", "RUST_LOG", "TEMP",
    "TMP", "TMPDIR", "RUST_BACKTRACE", "RUST_LIB_BACKTRACE", "RUST_MIN_STACK",
}
SCRUBBED_ENVIRONMENT_PREFIXES = bench_env.SCRUB_PREFIXES
LINKER_CAPTURE_SHIM = Path(__file__).with_name("capture-linker-invocation.py")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--capture-root",
        type=Path,
        action="append",
        default=[],
        help="capture population root (repeat to combine populations)",
    )
    parser.add_argument(
        "--capture-root-list",
        type=Path,
        action="append",
        default=[],
        help=(
            "file containing one capture population root per line; blank "
            "lines and # comments are ignored (repeatable)"
        ),
    )
    parser.add_argument("--linker-a", type=Path, required=True,
                        help="directory containing linker A as ld")
    parser.add_argument("--linker-b", type=Path, required=True,
                        help="directory containing linker B as ld")
    parser.add_argument(
        "--invocations-from",
        type=Path,
        help=(
            "reuse audited direct-link invocations from an earlier report; "
            "inputs are revalidated and one untimed base link warms each "
            "workload before measurement"
        ),
    )
    parser.add_argument("--name-a", default="A")
    parser.add_argument("--name-b", default="B")
    parser.add_argument(
        "--project",
        action="append",
        default=[],
        metavar="PROJECT",
        help=(
            "benchmark only this project name, with an optional numeric "
            "directory prefix ignored (repeatable)"
        ),
    )
    parser.add_argument(
        "--binary",
        action="append",
        default=[],
        metavar="BINARY",
        help="benchmark only this logical binary name (repeatable)",
    )
    parser.add_argument("--runs", type=int, default=9)
    parser.add_argument("--output-root", type=Path,
                        default=Path("/tmp/bald-captured-apps"))
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=267)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument(
        "--include-incomparable",
        action="store_true",
        help=(
            "include workloads with known cross-linker semantic differences; "
            "use only for diagnostics, not aggregate standings"
        ),
    )
    result = parser.parse_args()
    if result.runs < 1:
        parser.error("--runs must be positive")
    try:
        result.capture_root = capture_roots(
            result.capture_root, result.capture_root_list
        )
    except OSError as error:
        parser.error(str(error))
    if not result.capture_root:
        parser.error("one of --capture-root or --capture-root-list is required")
    return result


def capture_roots(direct: list[Path], root_lists: list[Path]) -> list[Path]:
    """Expand root-list files and de-duplicate roots without reordering them."""
    candidates = list(direct)
    for root_list in root_lists:
        base = root_list.resolve().parent
        for raw_line in root_list.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            root = Path(line).expanduser()
            candidates.append(root if root.is_absolute() else base / root)

    roots: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)
    return roots


def load_capture(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as source:
        value = json.load(source)
    if not isinstance(value, dict) or value.get("schema") != CAPTURE_SCHEMA:
        raise ValueError("unexpected capture schema")
    return value


def logical_binary_name(output: str) -> str:
    """Remove Cargo's content hash so repeated captures form one workload."""
    return RUST_ARTIFACT_HASH.sub("", Path(output).name)


def logical_project_name(project: str) -> str:
    """Remove an optional population-order prefix from a project directory."""
    return NUMBERED_PROJECT.sub("", project)


def capture_path(capture: dict[str, Any], token: str) -> Path:
    path = Path(token)
    if not path.is_absolute():
        path = Path(str(capture.get("cwd", ""))) / path
    return path


def compiles_source(capture: dict[str, Any]) -> bool:
    """Reject compiler commands that compile and link in one invocation.

    Their wall time is dominated by a compiler frontend common to both arms,
    so they are not linker benchmarks. A self-contained link-only capture must
    name the resulting object instead.
    """
    return any(
        isinstance(token, str)
        and not token.startswith("-")
        and capture_path(capture, token).is_file()
        and capture_path(capture, token).suffix.lower() in SOURCE_SUFFIXES
        for token in capture.get("arguments", [])
    )


def replay_arguments(arguments: list[str]) -> list[str]:
    """Remove output and linker-selection options owned by the harness."""
    result: list[str] = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument == "-o" and index + 1 < len(arguments):
            index += 2
            continue
        if argument.startswith("-o") and len(argument) > 2:
            index += 1
            continue
        if argument in {"-B", "-fuse-ld"} and index + 1 < len(arguments):
            index += 2
            continue
        if argument.startswith("-B") and len(argument) > 2:
            index += 1
            continue
        if argument.startswith("-fuse-ld="):
            index += 1
            continue
        result.append(argument)
        index += 1
    return result


def compiler_command(
    capture: dict[str, Any], driver: Path, output: Path
) -> tuple[list[str], Path]:
    compiler = Path(str(capture["compiler"]))
    arguments = capture.get("arguments")
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        raise RuntimeError(f"recorded compiler is not executable: {compiler}")
    if not isinstance(arguments, list) or not all(
        isinstance(argument, str) for argument in arguments
    ):
        raise RuntimeError("capture arguments are malformed")
    cwd = Path(str(capture["cwd"]))
    return (
        [
            str(compiler),
            f"-B{driver.resolve()}",
            *replay_arguments(arguments),
            "-o",
            str(output),
        ],
        cwd,
    )


def controlled_environment() -> dict[str, str]:
    environment = bench_env.controlled_environment()
    for name in list(environment):
        if name in SCRUBBED_ENVIRONMENT:
            environment.pop(name, None)
    environment.update(BALD_CACHE="0", LANG="C", LC_ALL="C", TZ="UTC")
    return environment


def classify_lto(capture: dict[str, Any]) -> dict[str, Any]:
    """Classify the link driver's effective LTO policy, retaining evidence.

    Compiler options are applied left-to-right, so the last ``-flto`` or
    ``-fno-lto`` policy wins. GCC's auto, jobserver, and numeric modes control
    full WPA/LTRANS LTO rather than LLVM ThinLTO. Unknown enabling values get
    their own stratum instead of being silently mixed with non-LTO links.
    """
    stratum = "non-lto"
    policy_argument: str | None = None
    evidence: list[str] = []
    arguments = capture.get("arguments", [])
    if not isinstance(arguments, list):
        arguments = []
    for argument in arguments:
        if not isinstance(argument, str):
            continue
        if argument == "-fno-lto":
            evidence.append(argument)
            policy_argument = argument
            stratum = "non-lto"
            continue
        if argument == "-flto":
            evidence.append(argument)
            policy_argument = argument
            stratum = "full-lto"
            continue
        if not argument.startswith("-flto="):
            continue
        evidence.append(argument)
        policy_argument = argument
        value = argument.partition("=")[2].lower()
        if value == "thin":
            stratum = "thin-lto"
        elif value in {"full", "auto", "jobserver"} or re.fullmatch(
            r"[1-9][0-9]*", value
        ):
            stratum = "full-lto"
        else:
            stratum = "unknown-lto"
    return {
        "stratum": stratum,
        "policy_argument": policy_argument,
        "evidence": evidence,
    }


def discover(root: Path) -> list[dict[str, Any]]:
    """Choose application outputs, excluding build scripts and proc macros.

    A package can have multiple real binaries. Keep any whose link command is
    at least 70% as large as the package maximum; the floor rejects small
    generators only in unsealed populations. Preserved captures are an
    explicit final-output manifest and do not need a Rust-sized argument
    count. Cargo metadata hashes are removed when grouping repeated builds; a
    self-contained capture wins over an ephemeral one, then the newest command
    wins.
    """
    workloads: list[dict[str, Any]] = []
    projects = root / "projects"
    if not projects.is_dir():
        raise ValueError(f"capture population has no projects directory: {root}")
    for project in sorted(path for path in projects.iterdir() if path.is_dir()):
        groups: dict[
            tuple[str, str],
            list[tuple[int, int, Path, dict[str, Any]]],
        ] = {}
        # Corpus generators may separate variants into capture/thin,
        # capture/full, and similar directories. Recurse so that this layout
        # remains directly consumable without flattening or renaming records.
        for path in (project / "capture").rglob("compiler-*.json"):
            try:
                capture = load_capture(path)
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if not capture.get("link"):
                continue
            binary = Path(str(capture.get("output", ""))).name
            if binary.endswith(".so") or binary.startswith("build_script_build-"):
                continue
            arguments = capture.get("arguments")
            if not isinstance(arguments, list):
                continue
            if compiles_source(capture):
                continue
            groups.setdefault((
                logical_binary_name(binary),
                classify_lto(capture)["stratum"],
            ), []).append(
                (len(arguments), int(capture.get("recorded_unix_ns", 0)), path, capture)
            )
        if not groups:
            continue
        candidates = [
            max(
                group,
                key=lambda row: (
                    row[3].get("preserved_input_directory") is not None,
                    row[1],
                    row[0],
                ),
            )
            for group in groups.values()
        ]
        # A sealed population can retain metadata for sibling executables even
        # though it copied inputs for only the intended application link. Once
        # a project has any preserved capture, treat that set as its explicit
        # manifest instead of rediscovering ephemeral siblings that merely
        # happen to remain reachable on this host.
        if any(
            candidate[3].get("preserved_input_directory") is not None
            for candidate in candidates
        ):
            candidates = [
                candidate
                for candidate in candidates
                if candidate[3].get("preserved_input_directory") is not None
            ]
        largest = max(candidate[0] for candidate in candidates)
        for argument_count, _, path, capture in sorted(candidates, reverse=True):
            preserved = capture.get("preserved_input_directory") is not None
            if not preserved and argument_count < max(120, largest * 7 // 10):
                continue
            captured_output = capture_path(capture, str(capture["output"]))
            files = [
                capture_path(capture, token)
                for token in capture["arguments"]
                if isinstance(token, str)
                and capture_path(capture, token) != captured_output
                and capture_path(capture, token).is_file()
            ]
            lto = classify_lto(capture)
            workloads.append({
                "project": project.name,
                "project_id": logical_project_name(project.name),
                "binary": Path(capture["output"]).name,
                "capture_root": str(root.resolve()),
                "capture_path": str(path),
                "capture": capture,
                "argument_count": argument_count,
                "direct_file_count": len(files),
                "direct_input_bytes": sum(item.stat().st_size for item in files),
                "compiler": str(capture.get("compiler", "")),
                # lto_mode is retained as the raw effective policy for older
                # report consumers; lto_stratum is the aggregate boundary.
                "lto_mode": lto["policy_argument"],
                "lto_stratum": lto["stratum"],
                "lto_evidence": lto["evidence"],
                "a_ms": [],
                "b_ms": [],
                "a_output_bytes": [],
                "b_output_bytes": [],
                "pair_orders": [],
                "errors": [],
            })
    return workloads


def discover_many(roots: list[Path]) -> list[dict[str, Any]]:
    """Combine populations, retaining the best copy of duplicate workloads.

    Corpus generations often number project directories differently. Treat a
    de-numbered project, logical binary name, and LTO stratum as one workload.
    This retains matched non-LTO/ThinLTO/full-LTO builds of an application
    while de-duplicating repeated captures within a stratum. A preserved,
    self-contained capture wins; otherwise prefer the newest record, then the
    larger link command. Root order is the final deterministic tie-breaker.
    """
    selected: dict[
        tuple[str, str, str],
        tuple[tuple[bool, int, int, int], dict[str, Any]],
    ] = {}
    for root_index, root in enumerate(roots):
        for workload in discover(root):
            capture = workload["capture"]
            key = (
                workload["project_id"],
                logical_binary_name(workload["binary"]),
                workload["lto_stratum"],
            )
            rank = (
                capture.get("preserved_input_directory") is not None,
                int(capture.get("recorded_unix_ns", 0)),
                workload["argument_count"],
                -root_index,
            )
            current = selected.get(key)
            if current is None or rank > current[0]:
                selected[key] = (rank, workload)
    return [
        selected[key][1]
        for key in sorted(selected)
    ]


def names_wild(name: str, directory: Path) -> bool:
    """Recognize a Wild arm from its benchmark label or driver directory."""
    return any(
        re.search(r"(^|[^a-z0-9])wild([^a-z0-9]|$)", value.lower())
        for value in (name, str(directory))
    )


def comparison_exclusion(
    workload: dict[str, Any],
    *,
    name_a: str,
    linker_a: Path,
    name_b: str,
    linker_b: Path,
) -> str | None:
    """Explain a known semantic mismatch, or return None when comparable."""
    has_wild = names_wild(name_a, linker_a) or names_wild(name_b, linker_b)
    arguments = workload["capture"].get("arguments", [])
    exports_dynamic = any(
        argument in {"-rdynamic", "--export-dynamic", "-Wl,--export-dynamic"}
        or (
            argument.startswith("-Wl,")
            and any(
                option in {"-E", "--export-dynamic"}
                for option in argument.removeprefix("-Wl,").split(",")
            )
        )
        for argument in arguments
    )
    if has_wild and exports_dynamic:
        return (
            "Wild does not implement executable export-dynamic semantics: "
            "it omits dynamic symbol exports emitted by Bald and GNU ld"
        )
    # A dynamic list names symbols nothing in the link references, so under LTO
    # they survive only if the linker claims them as roots for the plugin.
    # Wild does not: GDB linked by Wild publishes none of its nine libthread_db
    # entry points, where Bald and GNU ld publish all nine. Wild's ordinary
    # (non-LTO) dynamic-list handling agrees with both, so this stays narrow.
    lists_dynamic_symbols = any(
        option.startswith(("--dynamic-list", "--export-dynamic-symbol"))
        for argument in arguments
        if isinstance(argument, str) and argument.startswith("-Wl,")
        for option in argument.removeprefix("-Wl,").split(",")
    )
    if (
        has_wild
        and lists_dynamic_symbols
        and classify_lto(workload["capture"])["stratum"] != "non-lto"
    ):
        return (
            "Wild loses dynamic-list symbols under LTO: the plugin "
            "internalizes them because Wild does not claim them as roots, so "
            "it omits exports emitted by Bald and GNU ld"
        )
    return None


def exclusion_record(workload: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        key: workload[key]
        for key in (
            "project",
            "project_id",
            "binary",
            "capture_root",
            "capture_path",
            "lto_mode",
            "lto_stratum",
            "lto_evidence",
        )
    } | {"reason": reason}


def clean_output(path: Path) -> None:
    for candidate in (path, Path(f"{path}.bald-cache")):
        try:
            candidate.unlink()
        except FileNotFoundError:
            pass


def recorded_output(arguments: list[str], cwd: Path) -> Path | None:
    output: str | None = None
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument in {"-o", "--output"} and index + 1 < len(arguments):
            output = arguments[index + 1]
            index += 2
            continue
        if argument.startswith("--output="):
            output = argument.partition("=")[2]
        elif argument.startswith("-o") and len(argument) > 2:
            output = argument[2:]
        index += 1
    if output is None:
        return None
    path = Path(output)
    return (path if path.is_absolute() else cwd / path).resolve()


def reroute_output(arguments: list[str], output: Path) -> list[str]:
    """Replace the one linker output option in a cached direct invocation."""
    result: list[str] = []
    replacements = 0
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument in {"-o", "--output"} and index + 1 < len(arguments):
            result.extend((argument, str(output)))
            replacements += 1
            index += 2
            continue
        if argument.startswith("--output="):
            result.append(f"--output={output}")
            replacements += 1
        elif argument.startswith("-o") and len(argument) > 2:
            result.append(f"-o{output}")
            replacements += 1
        else:
            result.append(argument)
        index += 1
    if replacements != 1:
        raise RuntimeError(
            f"expected one cached linker output option, found {replacements}"
        )
    return result


def workload_key(row: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(row["project_id"]),
        logical_binary_name(str(row["binary"])),
        str(row["lto_stratum"]),
    )


def load_cached_invocations(path: Path) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Load one audited public invocation for every row in an old report."""
    with path.open(encoding="utf-8") as source:
        report = json.load(source)
    if (
        not isinstance(report, dict)
        or report.get("schema") != "bald.captured-app-benchmark"
        or not isinstance(report.get("results"), list)
    ):
        raise ValueError(f"unexpected captured-app report schema: {path}")
    result: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in report["results"]:
        if not isinstance(row, dict):
            continue
        invocation = row.get("a_invocation") or row.get("b_invocation")
        if not isinstance(invocation, dict):
            continue
        key = workload_key(row)
        if key in result:
            raise ValueError(f"duplicate cached workload {key}: {path}")
        result[key] = invocation
    return result


def cached_invocation(
    public: dict[str, Any], *, driver: Path, output: Path
) -> dict[str, Any]:
    """Reconstitute a private invocation with a new linker and output path."""
    arguments = public.get("argv")
    protocol_environment = public.get("protocol_environment", {})
    input_files = public.get("input_files")
    if (
        not isinstance(arguments, list)
        or not all(isinstance(argument, str) for argument in arguments)
        or not arguments
        or not isinstance(protocol_environment, dict)
        or not isinstance(input_files, dict)
    ):
        raise RuntimeError("cached invocation is malformed")
    command = reroute_output(arguments, output)
    command[0] = str((driver / "ld").resolve(strict=True))
    cwd = Path(str(public.get("cwd", "")))
    if not cwd.is_dir():
        raise RuntimeError(f"cached invocation cwd is unavailable: {cwd}")
    environment = controlled_environment()
    environment.update(protocol_environment)
    invocation = {
        "command": command,
        "cwd": cwd,
        "environment": environment,
        "protocol_environment": protocol_environment,
        "input_files": input_files,
    }
    invocation["input_manifest_sha256"] = bench_manifest.manifest_fingerprint(
        cwd=cwd,
        argv=command,
        identities=input_files,
    )
    return invocation


def validate_elf(output: Path, returncode: int) -> tuple[bool, int]:
    size = output.stat().st_size if output.is_file() else 0
    valid = returncode == 0 and size > 0
    if valid:
        with output.open("rb") as source:
            valid = source.read(4) == b"\x7fELF"
    return valid, size


def probe_invocation(
    *,
    driver: Path,
    capture: dict[str, Any],
    output: Path,
    probe_root: Path,
    timeout: int,
) -> tuple[dict[str, Any] | None, bool, int, str]:
    """Run the compiler once, recording the exact selected-linker command."""
    clean_output(output)
    shutil.rmtree(probe_root, ignore_errors=True)
    probe_root.mkdir(parents=True, exist_ok=False)
    wrapper = probe_root / "driver"
    records = probe_root / "records"
    trace = probe_root / "linker-inputs.strace"
    wrapper.mkdir()
    records.mkdir()
    (wrapper / "ld").symlink_to(LINKER_CAPTURE_SHIM)
    environment = controlled_environment()
    environment.update({
        "BALD_CAPTURE_LINKER_REAL": str((driver / "ld").resolve()),
        "BALD_CAPTURE_LINKER_RECORD_DIR": str(records),
        "BALD_CAPTURE_LINKER_TRACE": str(trace),
    })
    try:
        command, cwd = compiler_command(capture, wrapper, output)
        _, returncode, drained, diagnostic = bench_exec.run(
            command, cwd=cwd, environment=environment, timeout=timeout
        )
    except (KeyError, OSError, RuntimeError, TypeError) as error:
        clean_output(output)
        shutil.rmtree(probe_root, ignore_errors=True)
        return None, False, 0, str(error)
    valid, size = validate_elf(output, returncode)
    record_values = []
    for path in sorted(records.glob("linker-*.json")):
        try:
            record_values.append(json.loads(path.read_text()))
        except (OSError, json.JSONDecodeError):
            pass
    matching = [
        record
        for record in record_values
        if isinstance(record.get("argv"), list)
        and recorded_output(record["argv"], Path(str(record.get("cwd", cwd))))
        == output.resolve()
    ]
    if not drained:
        diagnostic = f"compiler probe process group did not drain; {diagnostic}"
        valid = False
    if len(matching) != 1:
        diagnostic = (
            f"expected one final-link invocation, found {len(matching)} "
            f"among {len(record_values)}; {diagnostic}"
        )
        valid = False
    invocation = None
    if valid:
        record = matching[0]
        direct_environment = controlled_environment()
        direct_environment.update(record.get("environment", {}))
        try:
            input_paths = bench_manifest.parse_strace_inputs(
                trace,
                excluded=(output, Path(f"{output}.bald-cache"), trace),
            )
            input_files = bench_manifest.file_identities(input_paths)
        except OSError as error:
            diagnostic = f"could not read resolved-input trace: {error}; {diagnostic}"
            valid = False
            input_files = {}
        invocation = {
            "command": [str((driver / "ld").resolve()), *record["argv"]],
            "cwd": Path(record["cwd"]),
            "environment": direct_environment,
            "protocol_environment": record.get("environment", {}),
            "input_files": input_files,
        }
        invocation["input_manifest_sha256"] = bench_manifest.manifest_fingerprint(
            cwd=invocation["cwd"],
            argv=invocation["command"],
            identities=input_files,
        )
    clean_output(output)
    shutil.rmtree(probe_root)
    return invocation, valid, size, diagnostic


def run_one(
    *,
    invocation: dict[str, Any],
    output: Path,
    timeout: int,
) -> tuple[float, bool, int, str]:
    clean_output(output)
    try:
        elapsed_ms, returncode, drained, diagnostic = bench_exec.run(
            invocation["command"],
            cwd=invocation["cwd"],
            environment=invocation["environment"],
            timeout=timeout,
        )
    except (KeyError, OSError, RuntimeError, TypeError) as error:
        return 0.0, False, 0, str(error)
    valid, size = validate_elf(output, returncode)
    valid &= drained
    if valid:
        diagnostic = ""
    elif not drained:
        diagnostic = f"linker process group did not drain; {diagnostic}"
    clean_output(output)
    return elapsed_ms, valid, size, diagnostic


def sha256(path: Path) -> str | None:
    try:
        path = path.resolve(strict=True)
    except OSError:
        return None
    if not path.is_file():
        return None
    return bench_manifest.sha256(path)


def public_invocation(invocation: dict[str, Any]) -> dict[str, Any]:
    return {
        "argv": invocation["command"],
        "cwd": str(invocation["cwd"]),
        "protocol_environment": invocation["protocol_environment"],
        "effective_environment_sha256": bench_manifest.environment_fingerprint(
            invocation["environment"]
        ),
        "input_manifest_sha256": invocation["input_manifest_sha256"],
        "input_files": invocation["input_files"],
    }


def assert_invocation_inputs_unchanged(workloads: list[dict[str, Any]]) -> None:
    identities: dict[str, dict[str, int | str]] = {}
    for workload in workloads:
        for tag in ("a", "b"):
            invocation = workload.get(f"_invocation_{tag}")
            if invocation is None:
                continue
            for path, identity in invocation["input_files"].items():
                previous = identities.setdefault(path, identity)
                if previous != identity:
                    raise SystemExit(
                        "captured benchmark input changed between compiler probes: "
                        f"{path}"
                    )
    changed = bench_manifest.changed_file_identities(identities)
    if changed:
        rendered = "\n".join(f"  {path}" for path in changed[:20])
        extra = f"\n  ... and {len(changed) - 20} more" if len(changed) > 20 else ""
        raise SystemExit(
            "captured benchmark inputs changed after compiler probes:\n"
            f"{rendered}{extra}"
        )


def serializable(workload: dict[str, Any]) -> dict[str, Any]:
    result = {
        key: value
        for key, value in workload.items()
        if key != "capture" and not key.startswith("_")
    }
    for tag in ("a", "b"):
        invocation = workload.get(f"_invocation_{tag}")
        if invocation is not None:
            result[f"{tag}_invocation"] = public_invocation(invocation)
    a_ms = result["a_ms"]
    b_ms = result["b_ms"]
    if a_ms and len(a_ms) == len(b_ms) and not result["errors"]:
        key = (
            f"captured:{result['project_id']}:"
            f"{logical_binary_name(result['binary'])}:"
            f"{result['lto_stratum']}:B/A"
        )
        ratio, low, high = bench_stats.paired_ratio(a_ms, b_ms, key)
        result.update({
            "a_median_ms": statistics.median(a_ms),
            "b_median_ms": statistics.median(b_ms),
            "paired_b_over_a": ratio,
            "paired_b_over_a_ci95": [low, high],
            "paired_b_over_a_estimand": bench_stats.ESTIMAND,
        })
    return result


def summarize_lto_strata(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Build separate fixed-population aggregates for every LTO stratum."""
    result: dict[str, dict[str, Any]] = {}
    for stratum in LTO_STRATA:
        candidates = [row for row in rows if row["lto_stratum"] == stratum]
        successful = [
            row for row in candidates if "paired_b_over_a" in row
        ]
        ratios = [row["paired_b_over_a"] for row in successful]
        aggregate = (
            bench_stats.aggregate_paired_ratio(
                [(row["a_ms"], row["b_ms"]) for row in successful],
                f"captured-apps:aggregate:{stratum}:B/A",
                joint_rounds=True,
            )
            if successful
            else None
        )
        result[stratum] = {
            "candidates": len(candidates),
            "successful": len(successful),
            "unsuccessful": len(candidates) - len(successful),
            "b_wins": sum(ratio < 1 for ratio in ratios),
            "b_over_a_geomean": aggregate[0] if aggregate else None,
            "b_over_a_geomean_ci95": list(aggregate[1:]) if aggregate else None,
            "b_over_a_median": statistics.median(ratios) if ratios else None,
            "aggregate_estimand": (
                f"equal-workload geomean of {bench_stats.ESTIMAND}"
            ),
            "ci_scope": (
                "paired outer-round noise conditional on this fixed stratum's "
                "workload set"
            ),
        }
    return result


def report_summary(
    rows: list[dict[str, Any]], *, excluded: int, unavailable: int
) -> dict[str, Any]:
    """Return population counts and LTO-separated latency summaries only."""
    successful = [row for row in rows if "paired_b_over_a" in row]
    return {
        "candidates": len(rows),
        "excluded": excluded,
        "successful": len(successful),
        "unavailable": unavailable,
        "aggregate_policy": "no cross-LTO-stratum latency aggregate",
        "strata": summarize_lto_strata(rows),
    }


def write_report(path: Path, report: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def main() -> int:
    args = parse_args()
    for driver in (args.linker_a, args.linker_b):
        if not (driver / "ld").exists():
            raise SystemExit(f"linker directory has no ld: {driver}")
    args.output_root.mkdir(parents=True, exist_ok=True)
    workloads = discover_many(args.capture_root)
    if args.project:
        requested = set(args.project)
        available = {
            name
            for workload in workloads
            for name in (workload["project"], workload["project_id"])
        }
        missing = sorted(requested - available)
        if missing:
            raise SystemExit(f"unknown or empty captured project: {', '.join(missing)}")
        workloads = [
            workload
            for workload in workloads
            if workload["project"] in requested or workload["project_id"] in requested
        ]
    if args.binary:
        requested = set(args.binary)
        available = {
            logical_binary_name(workload["binary"]) for workload in workloads
        }
        missing = sorted(requested - available)
        if missing:
            raise SystemExit(f"unknown captured binary: {', '.join(missing)}")
        workloads = [
            workload
            for workload in workloads
            if logical_binary_name(workload["binary"]) in requested
        ]

    exclusions: list[dict[str, Any]] = []
    if not args.include_incomparable:
        comparable: list[dict[str, Any]] = []
        for workload in workloads:
            reason = comparison_exclusion(
                workload,
                name_a=args.name_a,
                linker_a=args.linker_a,
                name_b=args.name_b,
                linker_b=args.linker_b,
            )
            if reason is None:
                comparable.append(workload)
            else:
                exclusions.append(exclusion_record(workload, reason))
        workloads = comparable
    for exclusion in exclusions:
        print(
            f"excluded {exclusion['project']:24s} {exclusion['binary']:40s} "
            f"{exclusion['reason']}",
            flush=True,
        )
    if not workloads:
        raise SystemExit("no comparable captured application links selected")
    print(
        f"discovered {len(workloads)} candidate application links "
        f"from {len(args.capture_root)} capture root(s)",
        flush=True,
    )
    start_load = os.getloadavg()
    host_controls_start = bench_manifest.linux_host_controls()
    affinity = (
        sorted(os.sched_getaffinity(0))
        if hasattr(os, "sched_getaffinity")
        else None
    )

    cached = None
    if args.invocations_from is not None:
        try:
            cached = load_cached_invocations(args.invocations_from)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            raise SystemExit(str(error)) from error

    active: list[int] = []
    for index, workload in enumerate(workloads):
        output = args.output_root / f"{index:03d}.output"
        capture = workload["capture"]
        if cached is None:
            a = probe_invocation(
                driver=args.linker_a,
                capture=capture,
                output=output,
                probe_root=args.output_root / f"probe-{index:03d}-a",
                timeout=args.timeout,
            )
            b = probe_invocation(
                driver=args.linker_b,
                capture=capture,
                output=output,
                probe_root=args.output_root / f"probe-{index:03d}-b",
                timeout=args.timeout,
            )
        else:
            try:
                public = cached[workload_key(workload)]
                invocation_a = cached_invocation(
                    public, driver=args.linker_a, output=output
                )
                invocation_b = cached_invocation(
                    public, driver=args.linker_b, output=output
                )
                a = (invocation_a, True, 0, "")
                b = (invocation_b, True, 0, "")
            except (KeyError, OSError, RuntimeError) as error:
                a = (None, False, 0, str(error))
                b = (None, False, 0, str(error))
        if a[1] and b[1] and a[0] is not None and b[0] is not None:
            workload["_invocation_a"] = a[0]
            workload["_invocation_b"] = b[0]
            active.append(index)
            state = "ready"
        else:
            workload["errors"].append({"stage": "probe", "a": a[3], "b": b[3]})
            state = "unavailable"
        print(f"  {workload['project']:24s} {workload['binary']:40s} {state}", flush=True)

    if cached is not None:
        assert_invocation_inputs_unchanged(workloads)
        print("warming cached invocations with one untimed base link", flush=True)
        warmed: list[int] = []
        for index in active:
            workload = workloads[index]
            output = args.output_root / f"{index:03d}.output"
            _, valid, _, diagnostic = run_one(
                invocation=workload["_invocation_a"],
                output=output,
                timeout=args.timeout,
            )
            if valid:
                warmed.append(index)
            else:
                workload["errors"].append({
                    "stage": "cached-warmup",
                    "a": diagnostic,
                })
                print(
                    f"  {workload['project']:24s} {workload['binary']:40s} "
                    "warmup unavailable",
                    flush=True,
                )
        active = warmed

    for round_index in range(args.runs):
        order = active.copy()
        random.Random(args.seed + round_index).shuffle(order)
        print(f"round {round_index + 1}/{args.runs}", flush=True)
        for index in order:
            workload = workloads[index]
            output = args.output_root / f"{index:03d}.output"
            arms = (
                ("a", workload["_invocation_a"]),
                ("b", workload["_invocation_b"]),
            )
            if not workload["pair_orders"]:
                workload["pair_orders"] = bench_stats.balanced_pair_orders(
                    args.runs,
                    f"captured-order:{args.seed}:{workload['project_id']}:"
                    f"{logical_binary_name(workload['binary'])}:"
                    f"{workload['lto_stratum']}",
                )
            if workload["pair_orders"][round_index] == "BA":
                arms = arms[::-1]
            pair: dict[str, tuple[float, bool, int, str]] = {}
            for tag, invocation in arms:
                pair[tag] = run_one(
                    invocation=invocation,
                    output=output,
                    timeout=args.timeout,
                )
            for tag in ("a", "b"):
                elapsed, valid, size, diagnostic = pair[tag]
                workload[f"{tag}_ms"].append(elapsed)
                workload[f"{tag}_output_bytes"].append(size)
                if not valid:
                    workload["errors"].append({
                        "stage": "sample",
                        "round": round_index,
                        "arm": tag,
                        "diagnostic": diagnostic,
                    })

    assert_invocation_inputs_unchanged(workloads)
    rows = [serializable(workload) for workload in workloads]
    successful = [row for row in rows if "paired_b_over_a" in row]
    summary = report_summary(
        rows,
        excluded=len(exclusions),
        unavailable=len(rows) - len(active),
    )
    strata = summary["strata"]
    report = {
        "schema": "bald.captured-app-benchmark",
        "version": 6,
        # Retain the singular field for consumers of version 1 reports.
        "capture_root": (
            str(args.capture_root[0].resolve())
            if len(args.capture_root) == 1
            else None
        ),
        "capture_roots": [str(root.resolve()) for root in args.capture_root],
        "linker_a": {"name": args.name_a, "directory": str(args.linker_a.resolve()),
                     "sha256": sha256(args.linker_a / "ld")},
        "linker_b": {"name": args.name_b, "directory": str(args.linker_b.resolve()),
                     "sha256": sha256(args.linker_b / "ld")},
        "runs": args.runs,
        "seed": args.seed,
        "measurement": {
            "timed_scope": "pre-exec-release-through-linker-parent-exit",
            "launcher": (
                "direct-linker-exec-from-audited-cached-probe"
                if cached is not None
                else "direct-linker-exec-from-untimed-compiler-probe"
            ),
            "invocations_from": (
                str(args.invocations_from.resolve())
                if args.invocations_from is not None
                else None
            ),
            "excluded": [
                "python-harness-fork-and-setup",
                "compiler-driver-setup",
                "post-parent-exit-descendant-teardown",
            ],
            "between_samples": "wait-for-linker-process-group-drain",
            "fresh_output": True,
            "bald_cache": False,
            "input_page_cache": (
                "warmed-by-cached-base-link"
                if cached is not None
                else "warmed-by-probe"
            ),
            "validation": "successful-exit-and-elf-magic",
            "speedup_estimand": bench_stats.ESTIMAND,
            "confidence_interval": (
                "paired percentile bootstrap; each LTO-stratum aggregate resamples "
                "whole outer rounds and conditions on that stratum's fixed rows"
            ),
            "lto_classification": (
                "captured compiler-driver link-policy arguments applied left-to-right"
            ),
            "lto_timing_scope": (
                "end-to-end direct-linker wall time, including linker-invoked LTO "
                "plugin/backend work before linker-parent exit; no compiler-work "
                "adjustment is subtracted"
            ),
            "aggregate_policy": (
                "separate non-LTO, ThinLTO, full-LTO, and unknown-LTO populations; "
                "no cross-stratum latency aggregate"
            ),
            "pair_order": "seeded AB/BA schedule balanced to within one and recorded per row",
            "cpu_affinity": affinity,
            "host_load_start": start_load,
            "host_load_end": os.getloadavg(),
            "host_controls_start": host_controls_start,
            "host_controls_end": bench_manifest.linux_host_controls(),
            "scrubbed_environment": sorted(SCRUBBED_ENVIRONMENT),
            "scrubbed_environment_prefixes": list(SCRUBBED_ENVIRONMENT_PREFIXES),
        },
        "exclusions": exclusions,
        "results": rows,
        "summary": summary,
    }
    write_report(args.json, report)
    for stratum in LTO_STRATA:
        stratum_rows = [
            row for row in successful if row["lto_stratum"] == stratum
        ]
        print(f"\n{stratum} paired standings (B/A below one means B wins)")
        if not stratum_rows:
            print("  no successful workloads")
        for row in sorted(stratum_rows, key=lambda item: item["paired_b_over_a"]):
            print(f"  {row['project']:24s} {row['binary']:38s} "
                  f"{row['paired_b_over_a']:.5f}")
        print(f"  aggregate: {strata[stratum]}")
    print(
        "\nsummary: "
        f"candidates={len(rows)} excluded={len(exclusions)} "
        f"successful={len(successful)} unavailable={len(rows) - len(active)}; "
        "no cross-LTO-stratum aggregate"
    )
    print(f"wrote {args.json}")
    # A missing probe is a broken corpus, not a smaller benchmark. Keep its
    # diagnostic in JSON, but also fail the command so automation cannot
    # silently publish standings that omitted an intended application.
    return 0 if len(successful) == len(workloads) else 1


if __name__ == "__main__":
    raise SystemExit(main())
