"""Shared process and file primitives for semantic fuzzers."""

from __future__ import annotations

import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def make_runner(
    finding_error: type[Exception],
    harness_error: type[Exception],
    *,
    default_timeout: float,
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
        if candidate or env:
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


def make_assembler(run, require_success, compiler="cc"):
    """Bind the common write/assemble/check sequence to a fuzzer's policy."""

    def assemble(case, stem, source):
        write_text(case / f"{stem}.s", source)
        result = run([compiler, "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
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


def available_arches(arches):
    """Names of the ``arches`` whose compiler, linker, and runner are installed."""
    found = []
    for name, spec in arches.items():
        if not shutil.which(spec["cc"]) or not shutil.which(spec["ld"]):
            continue
        if spec["run"] and not shutil.which(spec["run"][0]):
            continue
        found.append(name)
    return found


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
        return run_crash_command(command, cleanup=(input_path, output_path))

    return classify


def semantic_tools_available(name: str, bald: Path, tools) -> bool:
    """Check the tools, linker, and host needed by an x86-64 semantic oracle."""
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        print(f"skipping {name} fuzzing: missing " + ", ".join(missing))
        return False
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print(f"skipping {name} fuzzing: x86-64 execution oracle required")
        return False
    return True


def run_cases(prefix, budget, seed, fuzz_one, finding_error, harness_error):
    """Run ``fuzz_one(case, rng)`` in fresh case directories until ``budget``.

    At least one case runs. A failing case is moved under the work
    directory's failures/ and reported on stderr; the work directory is
    removed only when nothing failed. Returns ``(status, cases)``: status is
    2 for a harness error, 1 for a finding, and 0 when every case passed.
    """
    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix=prefix))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz_one(case, random.Random(case_seed))
            except harness_error as exc:
                target = failures / f"harness-{case_seed}"
                os.replace(case, target)
                print(f"harness error at case {cases}, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 2, cases
            except finding_error as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"finding-{case_seed}-{digest}"
                os.replace(case, target)
                print(f"[{cases}] finding, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 1, cases
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    return 0, cases


def add_coverage(covered, record_path):
    """Add a case record's reached coverage states to ``covered``; return the record."""
    record = json.loads(Path(record_path).read_text(encoding="utf-8"))
    for state, reached in record["coverage"].items():
        covered[state] = covered.get(state, 0) + int(reached)
    return record


def coverage_summary(covered) -> str:
    return ", ".join(f"{state} {count}" for state, count in sorted(covered.items()))


def write_text(path, contents) -> None:
    Path(path).write_text(contents, encoding="utf-8")


def sectioned_arrays(chunks, *, used=False):
    """Render initialized C arrays with the sections and alignment the model chose."""
    lines = []
    for chunk in chunks:
        attributes = f'section("{chunk["section"]}"), aligned({chunk["align"]})'
        if used:
            attributes += ", used"
        values = ", ".join(str(value) for value in chunk["values"])
        lines.append(
            f'__attribute__(({attributes})) '
            f'int {chunk["name"]}[{len(chunk["values"])}] = {{ {values} }};'
        )
    return "\n".join(lines) + "\n"


def run_crash_command(command, *, cleanup=(), cwd=None, encoded_signals=True):
    """Run a mutation case and classify it, cleaning scratch files on every exit."""
    try:
        result = subprocess.run(command, capture_output=True, timeout=10, cwd=cwd)
        return_code, stderr = result.returncode, result.stderr
    except subprocess.TimeoutExpired:
        return "HANG", b""
    finally:
        for path in cleanup:
            try:
                os.unlink(path)
            except OSError:
                pass
    if return_code < 0:
        return f"SIGNAL{-return_code}", stderr
    if return_code == 101 or b"panicked" in stderr:
        return "PANIC", stderr
    if encoded_signals and return_code > 128:
        return f"SIGNAL{return_code - 128}", stderr
    return None, stderr


def mutate_bytes(data, structured):
    """Shared byte-noise distribution; the remaining arm is format-specific."""
    b = bytearray(data)
    if len(b) < 64:
        return bytes(b)
    r = random.random()
    if r < 0.30:
        for _ in range(random.randint(1, 12)):
            b[random.randrange(len(b))] = random.randrange(256)
    elif r < 0.45:
        b = b[:random.randrange(1, len(b))]
    elif r < 0.55:
        i = random.randrange(len(b)); j = min(len(b), i + random.randrange(1, 128))
        for k in range(i, j):
            b[k] = 0
    else:
        structured(b)
    return bytes(b)


def run_mutations(seeds, mutate, classify, modes, crash_dir, work, budget):
    """Drive the ELF/Mach-O byte mutators with the same finding deduplication."""
    names = list(seeds)
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        m = mutate(seeds[random.choice(names)])
        verdict, err = classify(random.choice(modes), m)
        n += 1
        if verdict:
            key = (verdict, err[:80])
            if key not in seen:
                sig = hashlib.sha1(m).hexdigest()[:12]
                seen[key] = sig
                fn = os.path.join(crash_dir, f"{verdict}_{sig}.bin")
                Path(fn).write_bytes(m)
                print(f"[{n}] {verdict}: {fn}\n     {err[:120]!r}")
    print(f"\n{n} runs in {budget:.0f}s, {len(seen)} distinct findings")
    if not seen:
        print("clean: no crashes, panics, or hangs")
    shutil.rmtree(work, ignore_errors=True)
    return 1 if seen else 0


def preserve_failure(case, failures, case_seed, cases, error, *, kind=None, harness=False):
    """Preserve a semantic case with its seed and original classification."""
    if harness:
        tag = f"harness-{kind}" if kind else "harness"
        target = failures / f"{tag}-{case_seed}"
        message = f"harness error at case {cases}, seed {case_seed}: {error}"
    else:
        digest = hashlib.sha1(str(error).encode()).hexdigest()[:12]
        target = failures / f"{kind or 'finding'}-{case_seed}-{digest}"
        label = f"{kind} finding" if kind else "finding"
        message = f"[{cases}] {label}, seed {case_seed}: {error}"
    os.replace(case, target)
    print(message, file=sys.stderr)
    print(f"preserved at {target}", file=sys.stderr)
    return 2 if harness else 1
