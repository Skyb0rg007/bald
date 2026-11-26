#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Regenerate bald-llvm-yaml's LLVM-recorded cases, or compare against LLVM.

The cases pin what LLVM's own YAML parser reports for each input: the node
walk, every scalar value, and the first diagnostic. They are recorded by
crates/bald-llvm-yaml/tests/llvm/oracle.cpp, linked against libLLVM. With
--compare, the generated inputs (many more by default) are instead checked
against a build of the port's dumper, and only mismatches are printed.

usage: generate-llvm-yaml-cases.py [--llvm-config llvm-config-18] [--seed N]
       [--count N] [--compare]
"""
import argparse
import difflib
import json
import random
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "crates/bald-llvm-yaml"
CASES = CRATE / "tests/llvm/cases.jsonl"

FRAGS = ["a", "b", "key", "1", "0", "-1", "é", "名", "true", " ", "  ", "   ", "\t", "\n", "\n", "\n", "\r\n", "\r",
         ": ", ":", "- ", "-", "? ", "?", ",", ", ", "[", "]", "{", "}", "#", " # c", "'", "''", "\"", "\\",
         "\\n", "\\x41", "\\u00e9", "\\q", "\\\n", "&a ", "*a", "&", "*", "!", "!!str ", "!tag ", "!<foo> ",
         "!<foo1> ", "!<a%3Ab> ", "!<é> ", "|", "|-", "|+", ">", ">2", "|1", "---", "---\n", "--- ", "...",
         "...\n", "%YAML 1.2\n", "%TAG ! tag:x,1:\n", "%FOO\n", "\ufeff", "@", "`", "%", "\x01", "x y",
         "a:b", "http://x", "\u00a0", "\u2028", "  - ", "    ", "\n  ", "\n    ", "\n- ", "\n  - "]

# Inputs the VFS and text-stub readers rely on, and LLVM's quirks.
HANDPICKED = [
    "", "\n", "# only a comment\n", "a", "a: b", "- a\n- b", "[a, b]", "{a: b, c: d}", "a: b\nc: d\n",
    "version: 0\nroots: []", "version: 0\nroots: [\n", "version: 0\nversion: 0\nroots: []",
    "version: 0\ncase-sensitive: &flag true\nuse-external-names: *flag\nroots: []",
    "version: 0\nroots: [{type: file, name: before.obj, external-contents: a.obj}, "
    "{type: file, name: !<foo1> bad.obj, external-contents: b.obj}, {type: file, name: after.obj}]\nx: 1",
    "version: 0\nroots: [{type: file, name: a,\n name: !<foo1> b}]",
    "version: 0\nroots:\n - {type: file, name: a}\n - {type: file, name: !<foo1> b}\nversion: 1",
    "version: !<tag:yaml.org,2002:str> 0\nroots: []", "version: !<str> 0\nroots: !<seq> []",
    "version: !<é> 0", "!<foo1> {version: 0}", "{version: 0, roots: [{a: b}, {c: !<x1> d}], e: f}",
    "version: 0\nroots: []\n---\nversion: !<foo1> 0", "a: 1\n...\n---\nb: 2\n...\n",
    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /usr/lib/libTest.dylib\n"
    "current-version: 2.3.4\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n...\n",
    "--- !tapi-tbd-v2\narchs: &arch [ arm64 ]\nplatform: !!str macosx\ninstall-name: &root /root\n"
    "exports:\n  - archs: *arch\n    symbols: [ &symbol _foo ]\n    weak-def-symbols: [ *symbol ]\n",
    "exports:\n  - symbols: [\n      _foo, # inline ] comment\n    ]\n",
    "a: |\n  literal\n  text\n\nb: >\n  folded\n  text\n\n  para\nc: |-\n  strip\n\nd: |+\n  keep\n\n",
    "a: >2\n   indented\n  less\n", "- |\n text\n- >-\n  x\n", "k: |\n\n\n  late\n", "k: |\n     \n  short\n",
    "plain\n  folded\n\n  lines", "'single\n  folded '' quote'", "\"double \\t\\x41\\u00e9\\U0001F600 \\\n  cont\"",
    "\"bad \\q escape\"", "\"\\x4\"", "\"\\uD800\"", "\"\\U00110000\"", "'unterminated", "\"unterminated",
    "? explicit\n: value", "[? a : b, c]", "{a, b: c, : d}", "[a, , b]", "[a b]", "{a: b c: d}",
    "&a &b x", "!t !u x", "&anchor\n- a", "*alias", "- *a\n- &a b", "key: &a [1, 2]\nother: *a",
    "%YAML 1.2\n---\na", "%TAG ! tag:x,1:\n--- !foo bar", "%FOO\n---\na", "%YAML 1.2\na",
    "\ufeffa: b", "a: b\r\nc: d\r\n", "a: b\rc: d", "a:\tb", "a:\n\t- b", "- a\n -b", "  - a\n - b",
    "a:\n- b\n- c\nd: e", "- - a\n  - b\n- c", "[" * 30 + "x" + "]" * 30, "{a: " * 20 + "b" + "}" * 20,
    "key: " + "[" + ", ".join(f"s{i}" for i in range(300)) + "]", "- " + "x" * 1100 + ": v",
    "a: b # comment\n# c\nc: d", "a: 'q'#x", "a: \"q\"b", "@reserved", "`reserved", "a: -", "- -", "? ",
    "{a: [b, {c: d}], e: f}", "[{a: b}, [c], 'd', \"e\"]", "a: b: c", "a\n: b", "]", "}", ",", "a: ]",
]


def soup(rng):
    return "".join(rng.choice(FRAGS) for _ in range(rng.randint(1, 30)))


def scalar(rng):
    return rng.choice(["a", "bb", "1", "x y", "'q z'", "\"d\\tq\"", "é", "''", "\"\"", "!!str s", "&n v", "*n",
                       "a:b", "-x", "?y", ":z", "|\n  lit\n", ">-\n  f\n  g\n"])


def node(rng, depth, indent):
    r = rng.random()
    pad = " " * indent
    if depth > 3 or r < 0.35:
        return scalar(rng)
    if r < 0.5:
        return "[" + ", ".join(node(rng, depth + 1, indent) for _ in range(rng.randint(0, 3))) + "]"
    if r < 0.65:
        return "{" + ", ".join(f"{scalar(rng)}: {node(rng, depth + 1, indent)}" for _ in range(rng.randint(0, 3))) + "}"
    step = rng.choice([1, 2, 4])
    if r < 0.82:
        return "".join(f"\n{pad}{' ' * step}- {node(rng, depth + 1, indent + step + 2)}" for _ in range(rng.randint(1, 3)))
    return "".join(f"\n{pad}{' ' * step}k{i}: {node(rng, depth + 1, indent + step)}" for i in range(rng.randint(1, 3)))


def mutate(rng, text):
    for _ in range(rng.randint(0, 3)):
        at = rng.randint(0, len(text))
        op = rng.random()
        if op < 0.4:
            text = text[:at] + rng.choice(FRAGS) + text[at:]
        elif op < 0.8:
            text = text[:at] + text[at + rng.randint(1, 3):]
        else:
            text = text[:at] + text[at:].replace(" ", "\t", 1)
    return text


def structured(rng):
    docs = []
    for _ in range(rng.randint(1, 3)):
        body = "".join(f"k{i}: {node(rng, 1, 0)}\n" for i in range(rng.randint(1, 4)))
        docs.append(rng.choice(["", "---\n", "--- !tapi-tbd\n", "%YAML 1.2\n---\n"]) + body + rng.choice(["", "...\n"]))
    return mutate(rng, "".join(docs))


def longline(rng):
    items = [rng.choice(["a", "'q'", "\"d\"", "{k: v}", "[x]", "é", "k: v"]) for _ in range(rng.randint(100, 400))]
    text = rng.choice(["", "key: ", "- ", "? "]) + "[" + ", ".join(items) + "]" + rng.choice(["", ": v", "\nnext: 1"])
    return mutate(rng, text) if rng.random() < 0.5 else text


def blocks(rng):
    lines = []
    for _ in range(rng.randint(1, 6)):
        indent = rng.choice(["", " ", "  ", "    "])
        lines.append(indent + rng.choice(["k: |", "k: >", "k: |-", "k: >+", "k: |2", "- |", "- >1-", "k: >\t# c"]))
        for _ in range(rng.randint(0, 5)):
            lead = rng.choice(["", " ", "   ", "\t"]) * rng.randint(0, 3)
            lines.append(lead + rng.choice(["", "text", "more text", "  indented", "# hash", "\ttab"]))
    return rng.choice(["\n", "\r\n"]).join(lines) + rng.choice(["", "\n", "\n\n"])


def deep(rng):
    n = rng.randint(1, 60)
    opener, closer = rng.choice([("[", "]"), ("{a: ", "}"), ("- ", "")])
    if opener == "- ":
        return "".join("  " * i + "- \n" for i in range(n)) + "  " * n + "x"
    return opener * n + "x" + closer * rng.randint(0, n)


GENERATORS = [soup, structured, longline, blocks, deep, structured, soup]


def run(exe, cases):
    data = "".join(case + "\0" for case in cases).encode()
    result = subprocess.run([str(exe)], input=data, capture_output=True, check=True, timeout=1800)
    return result.stdout.split(b"\0")[:-1]


def cut(dump, llvm):
    """Where LLVM ends a token inside a character, the port's text holds the
    whole character (a `str` cannot hold part of one). Such streams fail at
    the leftover bytes; compare them with the character masked."""
    tail = rb"\xef\xbf\xbd$|[\x80-\xff]+$" if llvm else rb"[\xc0-\xff][\x80-\xbf]*$"
    return re.sub(rb"(raw=[^\n]*?)(?:" + tail + rb")", rb"\1<cut>", dump, flags=re.M)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--llvm-config", default="llvm-config-18")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--count", type=int)
    parser.add_argument("--compare", action="store_true", help="check the port instead of recording cases")
    args = parser.parse_args()
    rng = random.Random(args.seed)
    count = args.count or (100_000 if args.compare else 400)
    # Long lines make large records; the recorded set keeps only handpicked ones.
    generators = GENERATORS if args.compare else [g for g in GENERATORS if g is not longline]
    cases = HANDPICKED + [generators[i % len(generators)](rng) for i in range(count)]
    with tempfile.TemporaryDirectory() as scratch:
        oracle = Path(scratch) / "oracle"
        flags = lambda *query: subprocess.run([args.llvm_config, *query], capture_output=True, check=True, text=True).stdout.split()
        cxxflags = [f for f in flags("--cxxflags") if f != "-fno-exceptions"]
        subprocess.run(["clang++", "-O1", "-std=c++17", *cxxflags, str(CRATE / "tests/llvm/oracle.cpp"), "-o", str(oracle),
                        *flags("--ldflags"), *flags("--libs", "support"), f"-Wl,-rpath,{flags('--libdir')[0]}"],
                       check=True)
        expected = run(oracle, cases)
        if not args.compare:
            written = 0
            with CASES.open("w", encoding="utf-8") as out:
                for case, dump in zip(cases, expected):
                    try:
                        dump = dump.decode()
                    except UnicodeDecodeError:
                        continue  # A token cut inside a character; see cut().
                    out.write(json.dumps({"input": case, "llvm": dump}, ensure_ascii=False) + "\n")
                    written += 1
            print(f"wrote {written} cases to {CASES.relative_to(ROOT)}")
            return 0
        subprocess.run(["cargo", "build", "--release", "-p", "bald-llvm-yaml", "--example", "dump"], cwd=ROOT, check=True)
        actual = run(ROOT / "target/release/examples/dump", cases)
    def representable(dump):
        try:
            cut(dump, True).decode()
            return True
        except UnicodeDecodeError:
            return False  # Such as a \uD800 escape, whose UTF-8 is invalid.

    differ = [(case, x, y) for case, x, y in zip(cases, expected, actual) if x != y and cut(x, True) != cut(y, False)]
    mismatches = [(case, x, y) for case, x, y in differ if representable(x)]
    for case, x, y in mismatches[:5]:
        print("=== input", repr(case))
        x, y = x.decode(errors="replace").splitlines(), y.decode(errors="replace").splitlines()
        print("\n".join(difflib.unified_diff(x, y, "llvm", "port", lineterm="")))
    unrepresentable = len(differ) - len(mismatches)
    print(f"{len(cases)} cases, {len(mismatches)} mismatches, {unrepresentable} not representable in a Rust string")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
