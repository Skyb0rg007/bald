#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Keep environment access in bald-env.

Production code reads the environment through `bald_env` (its `Var` enum
lists every variable). Tests, benchmarks, build scripts and build tooling
may read the environment directly. Outside bald-env, a Bald variable is read
through its typed reader, not as a raw value. Each `BALD_*` variable in `Var` is either
in the README's table or named `BALD_INTERNAL_*`, which carries no stability
promise.
"""

from pathlib import Path
import re


EXEMPT_CRATES = {
    "bald-env",
    # Build tooling: build scripts and the LTO helper's build driver.
    "bald-build-runtime",
    "bald-lto-build",
    "bald-lto-build-lib",
    "bald-npm-build",
    "bald-npm-release",
    # Benchmark and test harnesses.
    "bald-bench",
    "bald-bench-support",
}
EXEMPT_PREFIXES = ("bald-test-support-",)

# A Bald variable's raw value, outside bald-env: its typed reader parses it
# there. Bald's handshakes between its own processes keep their formats with
# the code that writes them.
RAW_BALD = re.compile(
    r"\bbald_env::(?:get|get_string|is_set)\s*\(\s*(?:bald_env::)?Var::"
    r"(?!InternalGccMakeRoute\b|InternalEarlyExitWorker\b)"
    r"(?:Cache|Personality|LtoAdapter|LlvmPlugin|LargePages|Threads|Internal\w+)\b"
)
ACCESS = re.compile(
    r"\benv::(?:var|var_os|vars|vars_os|set_var|remove_var)\b"
    r"|\b(?:getenv|GetEnvironmentVariable[AW]?|environ)\b"
)
TEST_ATTRIBUTE = re.compile(r"#\[cfg\((?:all\()?test\b[^\]]*\]")
MODULE = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")
CODE = re.compile(
    r'(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)'
    r'|(?P<string>(?:b|c)?r(?P<hashes>\#*)"[\s\S]*?"(?P=hashes)|(?:b|c)?"(?:\\[\s\S]|[^"\\])*")'
    r"|'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\\n])'"
)


def blank(text: str) -> str:
    """Comments and literals as spaces, keeping line numbers."""
    return CODE.sub(lambda match: re.sub(r"[^\n]", " ", match.group()), text)


def test_regions(code: str) -> tuple[list[tuple[int, int]], list[str]]:
    """Spans of `#[cfg(test)]` items, and the names of out-of-line test modules."""
    regions, modules = [], []
    for attribute in TEST_ATTRIBUTE.finditer(code):
        if module := MODULE.match(code, attribute.end()):
            modules.append(module.group(1))
            continue
        brace, semicolon = code.find("{", attribute.end()), code.find(";", attribute.end())
        if brace < 0 or 0 <= semicolon < brace:
            continue
        depth, position = 0, brace
        while position < len(code):
            depth += {"{": 1, "}": -1}.get(code[position], 0)
            position += 1
            if depth == 0:
                break
        regions.append((attribute.start(), position))
    return regions, modules


def exempt(crate: str) -> bool:
    return crate in EXEMPT_CRATES or crate.startswith(EXEMPT_PREFIXES)


def accesses(source: Path) -> tuple[list[int], list[Path]]:
    code = blank(source.read_text("utf-8"))
    regions, modules = test_regions(code)
    lines = [
        code.count("\n", 0, match.start()) + 1
        for pattern in (ACCESS, RAW_BALD)
        for match in pattern.finditer(code)
        if not any(start <= match.start() < end for start, end in regions)
    ]
    directory = source.parent if source.name in ("lib.rs", "main.rs", "mod.rs") else source.with_suffix("")
    test_files = [path for name in modules for path in (directory / f"{name}.rs", directory / name)]
    return lines, test_files


VARIABLE = re.compile(r'=\s*"(BALD_[A-Z0-9_]+)"')
DOCUMENTED = re.compile(r"^\| `(BALD_[A-Z0-9_]+)` \|", re.MULTILINE)


def naming(root: Path) -> list[str]:
    """Bald's variables that are neither in the README nor named internal."""
    listing, readme = root / "crates/bald-env/src/lib.rs", root / "README.md"
    if not listing.exists():
        return []
    names = set(VARIABLE.findall(listing.read_text("utf-8")))
    documented = set(DOCUMENTED.findall(readme.read_text("utf-8"))) if readme.exists() else set()
    problems = [
        f"{name}: not in the README's table; name it BALD_INTERNAL_* or document it"
        for name in sorted(names - documented)
        if not name.startswith("BALD_INTERNAL_")
    ]
    problems += [f"{name}: in the README's table but not in bald_env::Var" for name in sorted(documented - names)]
    return problems


def main(root: Path | None = None) -> int:
    root = root if root is not None else Path(__file__).resolve().parent.parent
    found = []
    for manifest in sorted((root / "crates").glob("*/Cargo.toml")):
        if exempt(manifest.parent.name):
            continue
        sources = sorted((manifest.parent / "src").rglob("*.rs"))
        test_files: set[Path] = set()
        results = {}
        for source in sources:
            results[source], tests = accesses(source)
            test_files.update(tests)
        for source in sources:
            if source in test_files or any(parent in test_files for parent in source.parents):
                continue
            for line in results[source]:
                found.append(f"{source.relative_to(root)}:{line}: environment access outside bald-env")
    for entry in found:
        print(entry)
    if found:
        print("env-reads: add the variable to bald_env::Var and read it through bald_env;"
              " a Bald variable through its typed reader there")
        return 1
    if problems := naming(root):
        for entry in problems:
            print(f"env-reads: {entry}")
        return 1
    print("env-reads: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
