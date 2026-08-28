"""Shared process and file primitives for semantic fuzzers."""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Callable


def make_runner(
    finding_error: type[Exception],
    harness_error: type[Exception],
    *,
    default_timeout: float,
    candidate_environment: Callable[[], dict[str, str]] | None = None,
):
    """Build a runner that classifies candidate failures as fuzz findings."""

    def run(
        command,
        *,
        cwd,
        candidate: bool = False,
        timeout: float = default_timeout,
        env: dict[str, str] | None = None,
    ):
        child_env = None
        if candidate and candidate_environment is not None:
            child_env = candidate_environment()
            if env:
                child_env.update(env)
        elif candidate or env:
            child_env = dict(os.environ, **(env or {}))
            if candidate:
                child_env["BALD_CACHE"] = "0"
        try:
            return subprocess.run(
                [str(part) for part in command],
                cwd=cwd,
                env=child_env,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            error = finding_error if candidate else harness_error
            rendered = " ".join(str(part) for part in command)
            raise error(f"hang: {rendered}") from exc

    return run


def make_success_checker(
    finding_error: type[Exception],
    harness_error: type[Exception],
    *,
    default_candidate: bool = False,
    stderr_limit: int = 2000,
):
    """Build the common return-code checker with fuzzer error classification."""

    def require_success(result, what, *, candidate: bool = default_candidate):
        if result.returncode == 0:
            return
        error = finding_error if candidate else harness_error
        stderr = result.stderr.decode("utf-8", "replace")[-stderr_limit:]
        raise error(f"{what} failed ({result.returncode}):\n{stderr}")

    return require_success


def make_argument_parser(
    default_bald: Path,
    usage: str | None,
    *,
    reject_extra: bool = True,
):
    """Build the common ``[seconds] [seed] [--bald PATH]`` parser."""

    def parse_args(argv):
        budget = 60.0
        seed = 0
        bald = default_bald
        positional = []
        index = 1
        while index < len(argv):
            if argv[index] == "--bald":
                index += 1
                if index == len(argv):
                    raise SystemExit("--bald requires a path")
                bald = Path(argv[index]).resolve()
            else:
                positional.append(argv[index])
            index += 1
        if positional:
            budget = float(positional[0])
        if len(positional) > 1:
            seed = int(positional[1])
        if reject_extra and len(positional) > 2:
            raise SystemExit(usage)
        return budget, seed, bald

    return parse_args


def make_assembler(run, require_success):
    """Bind the common write/assemble/check sequence to a fuzzer's policy."""

    def assemble(case, stem, source):
        write_text(case / f"{stem}.s", source)
        result = run(["cc", "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
        require_success(result, f"assembling {stem}")

    return assemble


def make_executor(run, finding_error, harness_error):
    """Bind the semantic fuzzers' expected-exit-code oracle."""

    def execute(path, case, expected, *, candidate: bool = False):
        result = run([path], cwd=case, candidate=candidate)
        if result.returncode == expected:
            return
        error = finding_error if candidate else harness_error
        if result.returncode < 0:
            detail = f"signal {-result.returncode}"
        else:
            detail = f"exit {result.returncode}"
        raise error(f"{Path(path).name} returned {detail}, expected {expected}")

    return execute


def make_partial_linker(run, require_success):
    """Bind the shared relocatable-link subprocess policy."""

    def partial_link(linker, output, inputs, case, *, candidate: bool = False):
        arguments = ["-r", "--build-id=none"]
        if candidate:
            arguments.append("--no-fork")
        result = run(
            [linker, *arguments, "-o", output, *inputs],
            cwd=case,
            candidate=candidate,
        )
        require_success(result, f"building {output}", candidate=candidate)

    return partial_link


def randomized_bin_path_environment() -> dict[str, str]:
    """Select both linker-script binning paths across a fuzz campaign.

    Fuzz cases are normally too small to enter the parallel path naturally,
    so randomized forcing keeps both implementations covered.
    """
    path = "parallel" if random.random() < 0.5 else "serial"
    return dict(os.environ, BALD_CACHE="0", BALD_BIN_PATH=path)


def linker_driver_directory(case: Path, linker, name: str) -> Path:
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / "ld"
    if not link.exists():
        target = Path(linker)
        link.symlink_to(target if target.is_absolute() else shutil.which(linker))
    return directory


def make_crash_classifier(bald, work):
    """Build the mutation fuzzers' panic/signal/hang classifier."""

    def classify(arguments, data, good):
        with tempfile.NamedTemporaryFile(suffix=".o", delete=False, dir=work) as source:
            source.write(data)
            input_path = source.name
        output_path = os.path.join(work, "out.bin")
        command = [bald, "--no-fork", "-o", output_path] + [
            {"@IN@": input_path, "@GOOD@": good}.get(argument, argument)
            for argument in arguments
        ]
        try:
            result = subprocess.run(command, capture_output=True, timeout=10)
            return_code, stderr = result.returncode, result.stderr
        except subprocess.TimeoutExpired:
            return_code, stderr = "T", b""
        finally:
            for path in (input_path, output_path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
        if return_code == "T":
            return "HANG", b""
        if isinstance(return_code, int) and return_code < 0:
            return f"SIGNAL{-return_code}", stderr
        if return_code == 101 or b"panicked" in stderr:
            return "PANIC", stderr
        if isinstance(return_code, int) and return_code > 128:
            return f"SIGNAL{return_code - 128}", stderr
        return None, stderr

    return classify


def write_text(path, contents) -> None:
    Path(path).write_text(contents, encoding="utf-8")
