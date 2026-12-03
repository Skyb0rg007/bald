#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantic and robustness fuzzer for GNU-style ``@file`` expansion.

Valid cases place a freestanding two-object program behind whole and mid-token
quotes, whitespace and non-whitespace escapes, Unicode paths, and linear or
branching response trees.  Bald and GNU ld must both link it and both outputs
must exit 42.  Malformed cases cover cycles, excessive nesting and fan-out,
non-UTF-8/binary/NUL input, unmatched quotes, dangling escapes, long argument
lists and random text; Bald must reject or accept them without a panic, signal
or hang.

Usage: uv run --script scripts/fuzz-response.py [seconds] [seed] [--bald PATH]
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


def render_token(token: str, rng: random.Random, style: int | None = None) -> str:
    """Render one token using a GNU response-file spelling with the same value."""
    assert token
    style = rng.randrange(6) if style is None else style % 6
    if style == 0:
        return "".join(
            "\\" + character
            if character.isspace() or character in "'\"\\"
            else character
            for character in token
        )
    if style == 1 and "'" in token:
        # GNU ld does not accept a backslash-escaped apostrophe inside single quotes.
        return render_token(token, rng, 2)
    if style == 1:
        contents = "".join(
            "\\" + character if character in "'\\" else character
            for character in token
        )
        return f"'{contents}'"
    if style == 2:
        contents = "".join(
            "\\" + character if character in '\"\\' else character
            for character in token
        )
        return f'"{contents}"'
    if style == 3:
        # GNU backslash quoting applies to ordinary bytes too, not only spaces.
        # Force at least one such escape and vary the rest.
        forced = rng.randrange(len(token))
        return "".join(
            "\\" + character
            if character.isspace()
            or character in "'\"\\"
            or index == forced
            or rng.randrange(7) == 0
            else character
            for index, character in enumerate(token)
        )

    if style == 5:
        quote = '"' if "'" in token else rng.choice(("'", '"'))
        contents = "".join(
            "\\" + character if character in (quote, "\\") else character
            for character in token
        )
        return quote + contents + quote

    # Concatenate an unquoted prefix, quoted middle and unquoted suffix. For
    # paths, make the quoted span cover every space while retaining both bare
    # sides; for short option tokens, retain at least a bare prefix.
    if any(character in "'\"\\" for character in token):
        return render_token(token, rng, 3)
    whitespace = [index for index, character in enumerate(token) if character.isspace()]
    if whitespace and whitespace[0] > 0 and whitespace[-1] + 1 < len(token):
        start = rng.randrange(1, whitespace[0] + 1)
        end = rng.randrange(whitespace[-1] + 1, len(token))
    elif len(token) >= 3:
        start = rng.randrange(1, len(token) - 1)
        end = rng.randrange(start + 1, len(token))
    else:
        start, end = 1, len(token)
    quote = rng.choice(("'", '"'))
    return token[:start] + quote + token[start:end] + quote + token[end:]


def join_tokens(tokens: list[str], rng: random.Random) -> str:
    separators = (" ", "\n", "\t", "\r\n", "\v", "\f", " \n  ")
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
    # A second spelling of the fixture paths broadens both the UTF-8 and quote
    # surface without asking the assembler to run for every fuzz iteration.
    if rng.randrange(2) == 0:
        unicode_main = directory / "máin λ object.o"
        unicode_value = directory / "välue Ω object.o"
    else:
        unicode_main = directory / "máin 'single' \"double\" \\ object.o"
        unicode_value = directory / "välue 'single' \"double\" \\ object.o"
    shutil.copyfile(main_obj, unicode_main)
    shutil.copyfile(value_obj, unicode_value)
    objects = [str(unicode_main), str(unicode_value)]
    rng.shuffle(objects)
    tokens = ["-e", "_start", "--build-id=none", *objects]
    style = rng.randrange(6)

    if rng.randrange(2) == 0:
        leaf = directory / "leaf λ arguments.rsp"
        leaf.write_text(
            join_tokens(
                [
                    render_token(token, rng, style + index)
                    for index, token in enumerate(tokens)
                ],
                rng,
            ),
            encoding="utf-8",
        )
        current = leaf
    else:
        # Keep the option group first, but place each object behind its own
        # sibling. This exercises multiple recursive iterators at one depth.
        groups = [tokens[:3], [tokens[3]], [tokens[4]]]
        children: list[Path] = []
        for group_index, group in enumerate(groups):
            child = directory / f"branch {group_index} λ.rsp"
            child.write_text(
                join_tokens(
                    [
                        render_token(token, rng, style + group_index + token_index)
                        for token_index, token in enumerate(group)
                    ],
                    rng,
                ),
                encoding="utf-8",
            )
            children.append(child)
        current = directory / "branch root Ω.rsp"
        current.write_text(
            join_tokens(
                [
                    render_token(f"@{child}", rng, style + index + 2)
                    for index, child in enumerate(children)
                ],
                rng,
            ),
            encoding="utf-8",
        )

    for depth in range(rng.randint(0, 7)):
        parent = directory / f"nested λ level {depth}.rsp"
        reference = render_token(f"@{current}", rng, style + depth)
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
        [str(bald), "--flavor", "ld.bfd", "--no-fork", "-o", str(bald_output), response], directory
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
        first.write_text(render_token(f"@{first}", rng) + "\n", encoding="utf-8")
        return first, "self-cycle"
    if mode == 1:
        second = directory / "malformed second.rsp"
        first.write_text(render_token(f"@{second}", rng) + "\n", encoding="utf-8")
        second.write_text(render_token(f"@{first}", rng) + "\n", encoding="utf-8")
        return first, "mutual-cycle"
    if mode == 2:
        current = directory / "depth 80.rsp"
        current.write_text("missing-object.o\n", encoding="utf-8")
        for depth in reversed(range(80)):
            parent = directory / f"depth {depth}.rsp"
            parent.write_text(render_token(f"@{current}", rng) + "\n", encoding="utf-8")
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
    if mode == 6:
        alphabet = string.ascii_letters + string.digits + "@'\"\\-_/ \t\r\n\v\f"
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 16_384)))
        first.write_text(text, encoding="utf-8")
        return first, "random-text"
    if mode == 7:
        first.write_bytes(rng.randbytes(rng.randint(0, 16_384)))
        return first, "random-binary"
    if mode == 8:
        first.write_bytes(b"-e\0_start\r\nmissing\0object.o\n")
        return first, "embedded-NUL"
    if mode == 9:
        leaf = directory / "fanout leaf.rsp"
        leaf.write_text("--build-id=none\n", encoding="utf-8")
        current = leaf
        for depth in range(12):
            parent = directory / f"fanout {depth}.rsp"
            reference = render_token(f"@{current}", rng)
            parent.write_text(f"{reference}\n{reference}\n", encoding="utf-8")
            current = parent
        return current, "recursive-fanout"

    count = rng.randint(1, 20_000)
    first.write_text("unknown-response-argument\n" * count, encoding="utf-8")
    return first, "long-argument-list"


def run_malformed(directory: Path, rng: random.Random, bald: Path, mode: int) -> None:
    response, description = malformed_response(directory, rng, mode)
    output = directory / "malformed.out"
    result = invoke(
        [str(bald), "--flavor", "ld.bfd", "--no-fork", "-o", str(output), f"@{response}"], directory
    )
    classify_bald(result, description)
    if mode in (0, 1, 2, 3, 8, 9, 10) and result.returncode == 0:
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
            # Eleven malformed shapes followed by three semantic cases ensures
            # a short gate reaches every robustness class without starving the
            # valid quoting/tree oracle.
            mode = case_seed % 14
            try:
                if mode < 11:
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
