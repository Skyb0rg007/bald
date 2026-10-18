#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Ban Rust path attributes, including inactive and nested cfg_attr uses."""

from pathlib import Path
import re


TOKEN = re.compile(
    r'(?P<comment>//[^\n]*)|(?P<block>/\*)'
    r'|(?P<raw>(?:b|c)?r(?P<hashes>\#*)"[\s\S]*?"(?P=hashes))'
    r'|(?P<string>(?:b|c)?"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\\n])')"
    r'|(?P<word>(?:r#)?[^\W\d]\w*)|(?P<punct>\S)'
)
BLOCK = re.compile(r'/\*|\*/')


def tokens(text: str) -> list[tuple[str, int]]:
    result = []
    position = 0
    while match := TOKEN.search(text, position):
        position = match.end()
        if match.lastgroup == "block":
            depth = 1
            while depth and (end := BLOCK.search(text, position)):
                depth += 1 if end.group() == "/*" else -1
                position = end.end()
            if depth:
                break
        elif match.lastgroup in ("word", "punct"):
            value = match.group()
            if match.lastgroup == "word":
                value = value.removeprefix("r#")
            result.append((value, match.start()))
    return result


def attribute_paths(attribute: list[tuple[str, int]]) -> list[int]:
    if not attribute:
        return []
    name, position = attribute[0]
    if name == "path":
        return [position]
    if name != "cfg_attr" or len(attribute) < 3 or attribute[1][0] != "(":
        return []
    # Split top-level arguments, then ignore the first (the cfg predicate).
    arguments = [[]]
    depth = 0
    for token in attribute[2:-1]:
        value = token[0]
        if value == "," and depth == 0:
            arguments.append([])
            continue
        if value in ("(", "[", "{"):
            depth += 1
        elif value in (")", "]", "}"):
            depth -= 1
        arguments[-1].append(token)
    return [position for argument in arguments[1:] for position in attribute_paths(argument)]


def path_attribute_lines(text: str) -> list[int]:
    source = tokens(text)
    positions = []
    index = 0
    while index < len(source):
        if source[index][0] != "#":
            index += 1
            continue
        start = index + 1
        if start < len(source) and source[start][0] == "!":
            start += 1
        if start >= len(source) or source[start][0] != "[":
            index += 1
            continue
        end, depth = start + 1, 1
        while end < len(source) and depth:
            if source[end][0] == "[":
                depth += 1
            elif source[end][0] == "]":
                depth -= 1
            end += 1
        positions.extend(attribute_paths(source[start + 1:end - 1]))
        index = end
    return [text.count("\n", 0, position) + 1 for position in positions]


def main(root: Path | None = None) -> int:
    root = root if root is not None else Path(__file__).resolve().parent.parent
    found = []
    for directory in ("crates", "fuzz"):
        for source in sorted((root / directory).rglob("*.rs")):
            if "target" in source.relative_to(root).parts:
                continue
            for line in path_attribute_lines(source.read_text("utf-8")):
                found.append(f"{source.relative_to(root)}:{line}: forbidden #[path] attribute")
    for entry in found:
        print(entry)
    if found:
        print("path-attributes: use conventional modules or Cargo dependencies (AGENTS.md)")
        return 1
    print("path-attributes: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
