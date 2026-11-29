#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Keep `pub use` out of first-party crates except a few public ones.

The workspace denies `clippy::pub_use` rather than forbidding it so that the
embeddable linker crates can re-export the types their `link` signature names,
and bald-eh-frame-read the byte order its `records` takes.
Only those crates may mention the lint, and only as a crate-level
`#![expect(clippy::pub_use, reason = ...)]` (clippy ignores lint attributes on
`use` items). Every other crate must import items from their defining crate,
and a manifest may only tighten the lint to forbid. Re-exports name each item:
the public crates may not `pub use` a glob, not even a prelude.
"""

import re
import tomllib
from pathlib import Path

REEXPORTING_CRATES = {"bald-lib", "bald-elf-lib", "bald-macho-lib", "bald-pe-lib", "bald-wasm-lib", "bald-eh-frame-read"}
MENTION = re.compile(r"clippy\s*::\s*pub_use")
ALLOWED = re.compile(r"^#!\[expect\(clippy::pub_use, reason = \"[^\"]+\"\)\]\s*$")
DENIED = re.compile(r"#!?\[\s*forbid\(clippy::pub_use\)\]")
GLOB = re.compile(r"\bpub\s+use\b[^;]*::\s*\*")
REEXPORT = re.compile(r"^\s*pub\s+use\b", re.M)


def crate_of(root: Path, source: Path) -> str | None:
    parts = source.relative_to(root).parts
    return parts[1] if len(parts) > 2 and parts[0] == "crates" else None


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    found = []
    workspace = tomllib.loads((root / "Cargo.toml").read_text("utf-8"))
    level = workspace.get("workspace", {}).get("lints", {}).get("clippy", {}).get("pub_use")
    if level not in ("deny", "forbid"):
        found.append(f"Cargo.toml: [workspace.lints.clippy] pub_use must be deny or forbid, found {level!r}")
    for directory in ("crates", "fuzz"):
        for manifest in sorted((root / directory).rglob("Cargo.toml")):
            if "target" in manifest.relative_to(root).parts:
                continue
            lints = tomllib.loads(manifest.read_text("utf-8")).get("lints", {})
            override = lints.get("clippy", {}).get("pub_use", "forbid")
            if override != "forbid":
                found.append(f"{manifest.relative_to(root)}: crates may only tighten clippy::pub_use to forbid")
        for source in sorted((root / directory).rglob("*.rs")):
            if "target" in source.relative_to(root).parts:
                continue
            public = crate_of(root, source) in REEXPORTING_CRATES
            text = source.read_text("utf-8")
            if not public:
                for reexport in REEXPORT.finditer(text):
                    number = text.count("\n", 0, reexport.start()) + 1
                    found.append(f"{source.relative_to(root)}:{number}: import from the defining crate, not a re-export")
            if public:
                for glob in GLOB.finditer(text):
                    number = text.count("\n", 0, glob.start()) + 1
                    found.append(f"{source.relative_to(root)}:{number}: re-export items by name, not with *")
            for number, line in enumerate(text.split("\n"), 1):
                if not MENTION.search(line) or DENIED.search(line):
                    continue
                if public and ALLOWED.match(line):
                    continue
                found.append(f"{source.relative_to(root)}:{number}: {line.strip()}")
    for entry in found:
        print(entry)
    if found:
        print(
            "pub-use: only the crates in REEXPORTING_CRATES may re-export, each with "
            '#![expect(clippy::pub_use, reason = "...")]; see scripts/check-pub-use.py'
        )
        return 1
    print("pub-use: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
