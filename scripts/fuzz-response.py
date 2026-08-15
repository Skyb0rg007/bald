#!/usr/bin/env python3
"""Semantic and robustness fuzzer for GNU-style ``@file`` expansion.

Valid cases place a freestanding two-object program behind randomly quoted,
escaped and nested response files.  Bald and GNU ld must both link it and both
outputs must exit 42.  Malformed cases cover self/mutual cycles, excessive
nesting, non-UTF-8, unmatched quotes, dangling escapes and random text; Bald
must reject or accept them without a panic, signal or hang.

Usage: python3 scripts/fuzz-response.py [seconds] [seed] [--bald PATH]
"""

from __future__ import annotations

import argparse
import os
import platform
import random
import shutil
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class Finding(RuntimeError):
    pass


class HarnessError(RuntimeError):
    pass


def environment() -> dict[str, str]:
    result = os.environ.copy()
    result["BALD_CACHE"] = "0"
    return result


def invoke(
    command: list[str],
    cwd: Path,
    timeout: float = 5.0,
    timeout_error: type[RuntimeError] = Finding,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            timeout=timeout,
            env=environment(),
        )
    except subprocess.TimeoutExpired as error:
        raise timeout_error(f"hang: {' '.join(command)}") from error


def classify_bald(result: subprocess.CompletedProcess, what: str) -> None:
    stderr = result.stderr or b""
    if b"panicked" in stderr or result.returncode == 101:
        raise Finding(f"{what}: panic\n{stderr[-1200:].decode(errors='replace')}")
    if result.returncode < 0:
        raise Finding(
            f"{what}: signal {-result.returncode}\n"
            f"{stderr[-1200:].decode(errors='replace')}"
        )
    if result.returncode > 128:
        raise Finding(
            f"{what}: signal-like exit {result.returncode}\n"
            f"{stderr[-1200:].decode(errors='replace')}"
        )


def assemble(directory: Path, name: str, source: str) -> Path:
    assembly = directory / f"{name}.s"
    obj = directory / f"{name}.o"
    assembly.write_text(source, encoding="ascii")
    result = invoke(
        ["cc", "-c", str(assembly), "-o", str(obj)],
        directory,
        timeout_error=HarnessError,
    )
    if result.returncode != 0:
        raise HarnessError(
            f"assembler failed: {result.stderr[-1200:].decode(errors='replace')}"
        )
    return obj


def quote_token(token: str, rng: random.Random) -> str:
    """Render one response token using a syntax understood by GNU ld and Bald."""
    if not any(character.isspace() for character in token):
        return token
    style = rng.randrange(3)
    if style == 0 and "'" not in token:
        return f"'{token}'"
    if style == 1 and '"' not in token:
        return f'"{token}"'
    return "".join("\\" + character if character.isspace() else character for character in token)


def join_tokens(tokens: list[str], rng: random.Random) -> str:
    separators = (" ", "\n", "\t", " \n  ")
    return "".join(
        token + (rng.choice(separators) if index + 1 < len(tokens) else "\n")
        for index, token in enumerate(tokens)
    )


def write_valid_tree(
    directory: Path,
    rng: random.Random,
    main_obj: Path,
    value_obj: Path,
) -> Path:
    objects = [str(main_obj), str(value_obj)]
    rng.shuffle(objects)
    tokens = ["-e", "_start", "--build-id=none", *objects]
    leaf = directory / "leaf arguments.rsp"
    leaf.write_text(
        join_tokens([quote_token(token, rng) for token in tokens], rng),
        encoding="utf-8",
    )
    current = leaf
    for depth in range(rng.randint(0, 7)):
        parent = directory / f"nested level {depth}.rsp"
        reference = quote_token(f"@{current}", rng)
        parent.write_text(join_tokens([reference], rng), encoding="utf-8")
        current = parent
    return current


def run_valid(
    directory: Path,
    rng: random.Random,
    bald: Path,
    main_obj: Path,
    value_obj: Path,
) -> None:
    top = write_valid_tree(directory, rng, main_obj, value_obj)
    bald_output = directory / "bald.out"
    reference_output = directory / "gnu.out"
    response = f"@{top}"

    reference = invoke(
        ["ld", "-o", str(reference_output), response],
        directory,
        timeout_error=HarnessError,
    )
    if reference.returncode != 0:
        raise HarnessError(
            "GNU ld rejected a generated valid response tree:\n"
            + reference.stderr[-1600:].decode(errors="replace")
        )
    reference_run = invoke(
        [str(reference_output)], directory, timeout_error=HarnessError
    )
    if reference_run.returncode != 42:
        raise HarnessError(
            f"GNU-linked oracle returned {reference_run.returncode}, expected 42"
        )

    candidate = invoke(
        [str(bald), "--no-fork", "-o", str(bald_output), response], directory
    )
    classify_bald(candidate, "valid response tree")
    if candidate.returncode != 0:
        raise Finding(
            "Bald rejected a GNU-valid response tree:\n"
            + candidate.stderr[-1600:].decode(errors="replace")
        )
    candidate_run = invoke([str(bald_output)], directory)
    if candidate_run.returncode != 42:
        raise Finding(
            f"Bald-linked response output returned {candidate_run.returncode}, expected 42"
        )


def malformed_response(directory: Path, rng: random.Random, mode: int) -> tuple[Path, str]:
    first = directory / "malformed first.rsp"
    if mode == 0:
        first.write_text(quote_token(f"@{first}", rng) + "\n", encoding="utf-8")
        return first, "self-cycle"
    if mode == 1:
        second = directory / "malformed second.rsp"
        first.write_text(quote_token(f"@{second}", rng) + "\n", encoding="utf-8")
        second.write_text(quote_token(f"@{first}", rng) + "\n", encoding="utf-8")
        return first, "mutual-cycle"
    if mode == 2:
        current = directory / "depth 80.rsp"
        current.write_text("missing-object.o\n", encoding="utf-8")
        for depth in reversed(range(80)):
            parent = directory / f"depth {depth}.rsp"
            parent.write_text(quote_token(f"@{current}", rng) + "\n", encoding="utf-8")
            current = parent
        return current, "excessive-depth"
    if mode == 3:
        first.write_bytes(b"-e _start \xff\xfe\x80\n")
        return first, "non-UTF-8"
    if mode == 4:
        first.write_text(rng.choice(('"unterminated\n', "'unterminated\n")), encoding="utf-8")
        return first, "unterminated-quote"
    if mode == 5:
        first.write_text("missing-object.o\\", encoding="utf-8")
        return first, "dangling-escape"

    alphabet = string.ascii_letters + string.digits + "@'\"\\-_/ \t\n"
    text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 16_384)))
    first.write_text(text, encoding="utf-8")
    return first, "random-text"


def run_malformed(directory: Path, rng: random.Random, bald: Path, mode: int) -> None:
    response, description = malformed_response(directory, rng, mode)
    output = directory / "malformed.out"
    result = invoke(
        [str(bald), "--no-fork", "-o", str(output), f"@{response}"], directory
    )
    classify_bald(result, description)
    if mode in (0, 1, 2, 3) and result.returncode == 0:
        raise Finding(f"{description}: malformed response unexpectedly succeeded")


def host_supported(bald: Path) -> bool:
    missing = [tool for tool in ("cc", "ld") if shutil.which(tool) is None]
    if missing:
        print(f"skipping: response fuzzer needs {', '.join(missing)}")
        print("skipping: this is a loud skip, not a pass: response files were NOT fuzzed")
        return False
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        print("skipping: semantic response oracle needs a Linux x86-64 host")
        print("skipping: this is a loud skip, not a pass: response files were NOT fuzzed")
        return False
    if not os.access(bald, os.X_OK):
        raise SystemExit(f"build the release binary first ({bald} missing)")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seconds", nargs="?", type=float, default=60.0)
    parser.add_argument("seed", nargs="?", type=int, default=0)
    parser.add_argument("--bald", type=Path, default=DEFAULT_BALD)
    args = parser.parse_args()
    if args.seconds < 0:
        parser.error("seconds must be non-negative")
    # Cases run with their own working directory, so retain an absolute path
    # to a caller-supplied candidate just as the default already does.
    args.bald = args.bald.resolve()
    if not host_supported(args.bald):
        return 0

    root = Path(tempfile.mkdtemp(prefix="bald-rspfuzz-"))
    fixture = root / "fixture objects"
    fixture.mkdir()
    try:
        main_obj = assemble(
            fixture,
            "main object",
            ".text\n.globl _start\n.type _start,@function\n"
            "_start:\n  call response_value\n  mov %eax,%edi\n"
            "  mov $60,%eax\n  syscall\n.size _start,.-_start\n"
            '.section .note.GNU-stack,"",@progbits\n',
        )
        value_obj = assemble(
            fixture,
            "value object",
            ".text\n.globl response_value\n.type response_value,@function\n"
            "response_value:\n  mov $42,%eax\n  ret\n"
            ".size response_value,.-response_value\n"
            '.section .note.GNU-stack,"",@progbits\n',
        )
    except HarnessError as error:
        print(f"HARNESS ERROR: {error}")
        print(f"inputs preserved in {root}")
        return 2

    started = time.monotonic()
    cases = 0
    valid_cases = 0
    malformed_cases = 0
    try:
        while cases == 0 or time.monotonic() - started < args.seconds:
            case_seed = args.seed + cases
            rng = random.Random(case_seed)
            directory = root / f"case-{case_seed} with spaces"
            directory.mkdir()
            # Seven malformed shapes followed by two semantic cases ensures a
            # short gate reaches every robustness class without starving the
            # valid quoting/nesting oracle.
            mode = case_seed % 9
            try:
                if mode < 7:
                    run_malformed(directory, rng, args.bald, mode)
                    malformed_cases += 1
                else:
                    run_valid(directory, rng, args.bald, main_obj, value_obj)
                    valid_cases += 1
            except (Finding, HarnessError) as error:
                kind = "FINDING" if isinstance(error, Finding) else "HARNESS ERROR"
                print(f"[{cases + 1}] {kind} seed={case_seed}: {error}")
                print(
                    f"reproduce: {Path(__file__).resolve()} 0 {case_seed} "
                    f"--bald {args.bald.resolve()}"
                )
                print(f"inputs preserved in {directory}")
                return 1 if isinstance(error, Finding) else 2
            shutil.rmtree(directory)
            cases += 1
    finally:
        if not any(root.glob("case-*")):
            shutil.rmtree(root, ignore_errors=True)

    print(
        f"{cases} cases ({valid_cases} semantic, {malformed_cases} malformed), "
        "0 findings — clean"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
